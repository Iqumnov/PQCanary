--[[
  PQCanary Neovim Scanner Engine
  Real-time Post-Quantum Cryptographic Analysis
  Copyright (C) 2026 Matvei Igumnov - Apache License 2.0
--]]

local rules_module = require("pqcanary.rules")
local M = {}

-- Severity mapping to Neovim diagnostic severity
local SEVERITY_MAP = {
  CRITICAL = vim.diagnostic.severity.ERROR,
  HIGH = vim.diagnostic.severity.ERROR,
  MEDIUM = vim.diagnostic.severity.WARN,
  LOW = vim.diagnostic.severity.INFO,
  INFO = vim.diagnostic.severity.HINT,
}

local SEVERITY_RANKS = {
  CRITICAL = 4,
  HIGH = 3,
  MEDIUM = 2,
  LOW = 1,
  INFO = 0,
}

local function compute_grade(penalty, counts)
  if penalty >= 70 or counts.CRITICAL >= 3 then
    return "F"
  elseif penalty >= 45 or counts.CRITICAL >= 1 then
    return "D"
  elseif penalty >= 25 or counts.HIGH >= 2 then
    return "C"
  elseif penalty >= 10 or counts.HIGH >= 1 or counts.MEDIUM >= 2 then
    return "B"
  elseif penalty > 0 then
    return "A"
  end
  return "A+"
end

local SEVERITY_SCORES = {
  CRITICAL = 25,
  HIGH = 15,
  MEDIUM = 5,
  LOW = 1,
  INFO = 0,
}

-- Compiled regex cache (vim.regex)
local compiled_cache = nil

function M.get_compiled_rules()
  if compiled_cache then
    return compiled_cache
  end

  compiled_cache = {}
  for _, rule in ipairs(rules_module.rules) do
    local ok, regex = pcall(vim.regex, rule.vim_pattern)
    if ok and regex then
      table.insert(compiled_cache, {
        rule = rule,
        regex = regex,
      })
    end
  end
  return compiled_cache
end

--- Scan text lines in a buffer and return diagnostic items
--- @param bufnr number Buffer number
--- @param lines table Array of line strings
--- @param min_severity string|nil Minimum severity threshold
--- @return table diagnostics Array of vim.diagnostic tables
--- @return table stats Summary stats (total, grade, critical, high, medium, low)
function M.scan_lines(bufnr, lines, min_severity)
  local compiled = M.get_compiled_rules()
  local diagnostics = {}
  local penalty = 0
  local min_rank = SEVERITY_RANKS[string.upper(min_severity or "INFO")] or 0
  local counts = {
    CRITICAL = 0,
    HIGH = 0,
    MEDIUM = 0,
    LOW = 0,
    INFO = 0,
  }

  local suppressions = {}
  for line_idx, line in ipairs(lines) do
    local lower_line = string.lower(line)
    local is_next = string.find(lower_line, "pqcanary:ignore%-next%-line", 1, false)
      or string.find(lower_line, "cryptoscan:ignore%-next%-line", 1, false)
    local is_cur = string.find(lower_line, "pqcanary:ignore", 1, false)
      or string.find(lower_line, "cryptoscan:ignore", 1, false)
    if is_next or is_cur then
      local target_lnum = is_next and (line_idx + 1) or line_idx
      local id_match = string.match(line, "[pPcC][qQrR][cCyY]%a*:ignore%-?n?e?x?t?%-?l?i?n?e?%s+([A-Za-z0-9_%-]+)")
      suppressions[target_lnum] = suppressions[target_lnum] or {}
      table.insert(suppressions[target_lnum], id_match or "*")
    end
  end

  local function is_suppressed(line_idx, rule_id)
    local list = suppressions[line_idx]
    if not list then return false end
    for _, sup in ipairs(list) do
      if sup == "*" or sup == rule_id then return true end
    end
    return false
  end

  for line_idx, line in ipairs(lines) do
    if #line > 0 and #line < 65536 then -- Skip excessively long minified lines for performance
      for _, item in ipairs(compiled) do
        local rule = item.rule
        local sev_upper = string.upper(rule.severity or "MEDIUM")
        local sev_rank = SEVERITY_RANKS[sev_upper] or 0
        local is_actionable = string.lower(rule.quantum_risk or "") ~= "safe"
          or sev_upper == "CRITICAL"
          or sev_upper == "HIGH"
          or sev_upper == "MEDIUM"
        if is_actionable and sev_rank >= min_rank and not is_suppressed(line_idx, rule.id) then
          local regex = item.regex
          local is_start_anchored = type(rule.vim_pattern) == "string"
            and (rule.vim_pattern:match("^\\v%^") ~= nil or rule.vim_pattern:match("^\\c\\v%^") ~= nil or rule.vim_pattern:match("^%^") ~= nil)

          local s, e = regex:match_str(line)
          while s and e do
            local start_col = s
            local end_col = e
            local matched_text = string.sub(line, start_col + 1, end_col)

            counts[sev_upper] = (counts[sev_upper] or 0) + 1
            penalty = penalty + (SEVERITY_SCORES[sev_upper] or 0)

            local severity_level = SEVERITY_MAP[sev_upper] or vim.diagnostic.severity.WARN
            local risk_prefix = "[PQ-RISK: " .. sev_upper .. "]"

            local message = string.format(
              "%s %s (%s)\n• Issue: %s\n• Remediation: %s",
              risk_prefix,
              rule.name,
              rule.id,
              rule.description,
              rule.remediation
            )

            table.insert(diagnostics, {
              bufnr = bufnr,
              lnum = line_idx - 1,
              end_lnum = line_idx - 1,
              col = start_col,
              end_col = end_col,
              severity = severity_level,
              message = message,
              source = "PQCanary",
              code = rule.id,
              user_data = {
                rule = rule,
                matched_text = matched_text,
                remediation = rule.remediation,
                quantum_risk = rule.quantum_risk,
              },
            })

            -- Check for next match on the same line if end_col progressed and pattern is not ^-anchored
            if not is_start_anchored and end_col > start_col then
              local rest_line = string.sub(line, end_col + 1)
              local next_s, next_e = regex:match_str(rest_line)
              if next_s and next_e then
                s = end_col + next_s
                e = end_col + next_e
              else
                s = nil
              end
            else
              s = nil
            end
          end
        end
      end
    end
  end

  local grade = compute_grade(penalty, counts)

  local stats = {
    total = #diagnostics,
    penalty = penalty,
    grade = grade,
    counts = counts,
  }

  return diagnostics, stats
end

--- Scan a buffer using the external PQCanary CLI if available
--- @param bufnr number Buffer number
--- @param file_path string Path to file
--- @param callback function Callback receiving (diagnostics, stats)
--- @param min_severity string|nil Minimum severity threshold
function M.scan_with_cli(bufnr, file_path, callback, min_severity)
  if vim.fn.executable("pqcanary") ~= 1 then
    return false
  end

  local min_rank = SEVERITY_RANKS[string.upper(min_severity or "INFO")] or 0
  local cmd = { "pqcanary", "scan", file_path, "--format", "json" }
  local output = {}

  vim.fn.jobstart(cmd, {
    stdout_buffered = true,
    on_stdout = function(_, data)
      if data then
        for _, line in ipairs(data) do
          if line ~= "" then
            table.insert(output, line)
          end
        end
      end
    end,
    on_exit = function(_, exit_code)
      if not vim.api.nvim_buf_is_valid(bufnr) then
        return
      end
      if (exit_code == 0 or exit_code == 1) and #output > 0 then
        local raw_json = table.concat(output, "\n")
        local json_start = raw_json:find("[%[{]")
        local clean_json = json_start and raw_json:sub(json_start) or raw_json
        local ok, parsed = pcall(vim.fn.json_decode, clean_json)
        local list = ok and type(parsed) == "table" and (parsed.findings or parsed) or nil
        if type(list) == "table" and (exit_code == 0 or #list > 0) then
          local diagnostics = {}
          local penalty = 0
          local counts = { CRITICAL = 0, HIGH = 0, MEDIUM = 0, LOW = 0, INFO = 0 }
          local buf_lines = vim.api.nvim_buf_get_lines(bufnr, 0, -1, false)
          for _, finding in ipairs(list) do
            if type(finding) == "table" and (finding.severity or finding.vulnerability_class or finding.rule_id) then
              local sev = string.upper(finding.severity or "MEDIUM")
              local qr = string.lower(tostring(finding.quantum_risk or ""))
              local sev_rank = SEVERITY_RANKS[sev] or 0
              local is_actionable = qr ~= "safe"
                or sev == "CRITICAL"
                or sev == "HIGH"
                or sev == "MEDIUM"
              if is_actionable and sev_rank >= min_rank then
                counts[sev] = (counts[sev] or 0) + 1
                penalty = penalty + (SEVERITY_SCORES[sev] or 0)
                local lnum = math.max(0, (finding.line_number or finding.line or 1) - 1)
                local col = math.max(0, (finding.column_number or finding.column or 1) - 1)
                local line_str = buf_lines[lnum + 1] or ""
                local token_match = string.match(string.sub(line_str, col + 1), "^([A-Za-z0-9_%-]+)")
                local end_col = token_match and (col + #token_match) or math.min(#line_str, col + 10)
                local matched_text = string.sub(line_str, col + 1, end_col)
                local title = finding.vulnerability_class or finding.rule_name or "Vulnerability"
                local rem = finding.remediation or "Upgrade to Post-Quantum Standard (FIPS 203/204/205)"
                table.insert(diagnostics, {
                  bufnr = bufnr,
                  lnum = lnum,
                  end_lnum = lnum,
                  col = col,
                  end_col = end_col,
                  severity = SEVERITY_MAP[sev] or vim.diagnostic.severity.WARN,
                  message = string.format(
                    "[%s] %s: %s\nRemediation: %s",
                    finding.rule_id or "PQCANARY",
                    title,
                    finding.description or "",
                    rem
                  ),
                  source = "PQCanary CLI",
                  code = finding.rule_id,
                  user_data = {
                    rule = {
                      id = finding.rule_id or "PQCANARY",
                      name = title,
                      remediation = rem,
                    },
                    matched_text = matched_text,
                    remediation = rem,
                    quantum_risk = finding.quantum_risk or "Vulnerable",
                  },
                })
              end
            end
          end
          callback(diagnostics, {
            total = #diagnostics,
            penalty = penalty,
            grade = compute_grade(penalty, counts),
            counts = counts,
          })
          return
        end
      end
      -- Fallback to lua scanner on failure
      local lines = vim.api.nvim_buf_get_lines(bufnr, 0, -1, false)
      local diag, stats = M.scan_lines(bufnr, lines, min_severity)
      callback(diag, stats)
    end,
  })
  return true
end

return M

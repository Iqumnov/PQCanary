class Pqcanary < Formula
  desc "Universal Post-Quantum Cryptographic Security Scanner & CBOM Generator"
  homepage "https://pqcanary.iqumnov.com"
  version "1.0.0"
  license "Apache-2.0"

  on_macos do
    if Hardware::CPU.arm?
      url "https://github.com/Iqumnov/PQCanary/releases/download/v1.0.0/pqcanary-v1.0.0-aarch64-apple-darwin.tar.gz"
      # Replace with actual tarball SHA-256 after cutting v1.0.0 release
      sha256 :no_check
    else
      url "https://github.com/Iqumnov/PQCanary/releases/download/v1.0.0/pqcanary-v1.0.0-x86_64-apple-darwin.tar.gz"
      # Replace with actual tarball SHA-256 after cutting v1.0.0 release
      sha256 :no_check
    end
  end

  on_linux do
    if Hardware::CPU.arm?
      url "https://github.com/Iqumnov/PQCanary/releases/download/v1.0.0/pqcanary-v1.0.0-aarch64-unknown-linux-musl.tar.gz"
      # Replace with actual tarball SHA-256 after cutting v1.0.0 release
      sha256 :no_check
    else
      url "https://github.com/Iqumnov/PQCanary/releases/download/v1.0.0/pqcanary-v1.0.0-x86_64-unknown-linux-musl.tar.gz"
      # Replace with actual tarball SHA-256 after cutting v1.0.0 release
      sha256 :no_check
    end
  end

  def install
    bin.install "pqcanary"
    bin.install "pqcanary-mcp" if File.exist?("pqcanary-mcp")
  end

  test do
    system "#{bin}/pqcanary", "--version"
  end
end


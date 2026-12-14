import { Title, Meta, Link } from "@solidjs/meta";
import type { Accessor } from "solid-js";

export interface ScannerSeoAndBackdropsProps {
  isDarkMode: Accessor<boolean>;
  themeBgLight: Accessor<string>;
  themeBgDark: Accessor<string>;
  onTextMeasureRef: (el: HTMLSpanElement) => void;
  onHeightMeasureRef: (el: HTMLDivElement) => void;
}

export function ScannerSeoAndBackdrops(props: ScannerSeoAndBackdropsProps) {
  return (
    <>
      {/* Comprehensive SEO Meta Tags */}
      <Title>PQCanary | Enterprise Post-Quantum Cryptographic Security Platform</Title>
      <Meta name="description" content="Universal enterprise post-quantum cryptographic security scanner, NIST FIPS 203/204/205 audit engine, Z3 concolic solver, and CycloneDX 1.7 CBOM generator." />
      <Meta name="keywords" content="post-quantum cryptography, PQC, quantum security, NIST FIPS 203, ML-KEM, ML-DSA, CBOM, CycloneDX, cryptographic bill of materials, AST scanner, quantum safe, cybersecurity, Z3 concolic" />
      <Meta name="author" content="Matvei Igumnov" />
      <Meta name="robots" content="index, follow" />

      {/* Canonical Link & Favicons */}
      <Link rel="canonical" href="https://pqcanary.iqumnov.com/" />
      <Link rel="manifest" href="/manifest.webmanifest" />
      <Link rel="icon" type="image/svg+xml" href={props.isDarkMode() ? "/PQCanary-dark.svg" : "/PQCanary.svg"} />
      <Link rel="alternate icon" type="image/png" href="/favicon.png" />

      {/* Open Graph Protocol (1200x630 Optimized Social Preview) */}
      <Meta property="og:type" content="website" />
      <Meta property="og:site_name" content="PQCanary" />
      <Meta property="og:title" content="PQCanary | Enterprise Post-Quantum Cryptographic Security & Audit Platform" />
      <Meta property="og:description" content="Automated discovery, concolic SMT verification, and CycloneDX 1.7 CBOM generation. Defend your codebase against Harvest Now, Decrypt Later quantum threats." />
      <Meta property="og:url" content="https://pqcanary.iqumnov.com/" />
      <Meta property="og:image" content="https://pqcanary.iqumnov.com/og-banner.png" />
      <Meta property="og:image:secure_url" content="https://pqcanary.iqumnov.com/og-banner.png" />
      <Meta property="og:image:type" content="image/png" />
      <Meta property="og:image:width" content="1200" />
      <Meta property="og:image:height" content="630" />
      <Meta property="og:image:alt" content="PQCanary Enterprise Post-Quantum Cryptographic Security Platform" />
      <Meta property="og:locale" content="en_US" />

      {/* Twitter Cards */}
      <Meta name="twitter:card" content="summary_large_image" />
      <Meta name="twitter:site" content="@PQCanary" />
      <Meta name="twitter:creator" content="@Iqumnov" />
      <Meta name="twitter:title" content="PQCanary | Enterprise Post-Quantum Cryptographic Security & Audit Platform" />
      <Meta name="twitter:description" content="Automated discovery, concolic SMT verification, and CycloneDX 1.7 CBOM generation. Defend your codebase against Harvest Now, Decrypt Later quantum threats." />
      <Meta name="twitter:image" content="https://pqcanary.iqumnov.com/og-banner.png" />
      <Meta name="twitter:image:alt" content="PQCanary Enterprise Post-Quantum Cryptographic Security Platform" />

      {/* Schema.org Structured Data (JSON-LD) */}
      <script type="application/ld+json">
        {JSON.stringify({
          "@context": "https://schema.org",
          "@type": "SoftwareApplication",
          "name": "PQCanary",
          "applicationCategory": "SecurityApplication",
          "operatingSystem": "Cross-platform (Linux, Windows, macOS, Web, Kubernetes)",
          "description": "Enterprise Post-Quantum Cryptographic Scanner, Concolic SMT Execution Engine, and CycloneDX 1.7 CBOM Generator adhering to NIST FIPS 203, 204, and 205.",
          "offers": {
            "@type": "Offer",
            "price": "0",
            "priceCurrency": "USD"
          },
          "author": {
            "@type": "Person",
            "name": "Matvei Igumnov"
          }
        })}
      </script>

      {/* Hidden Off-Screen Span for 100% Pixel-Exact Text Width Measurement */}
      <span
        ref={props.onTextMeasureRef}
        aria-hidden="true"
        style={{
          position: "absolute",
          visibility: "hidden",
          "pointer-events": "none",
          top: "-9999px",
          left: "-9999px",
          height: "0",
          overflow: "hidden",
          "white-space": "pre",
          "font-family": "'JetBrains Mono', 'Fira Code', 'Cascadia Code', 'SF Mono', Consolas, monospace",
          "font-size": "clamp(1rem, 2.2vw, 1.25rem)",
          "font-weight": "300",
          "line-height": "1.6",
          "letter-spacing": "-0.01em"
        }}
      />

      {/* Hidden Off-Screen Div for Zero-Flicker Zero-Collapse Textarea Height Measurement */}
      <div
        ref={props.onHeightMeasureRef}
        aria-hidden="true"
        style={{
          position: "absolute",
          visibility: "hidden",
          "pointer-events": "none",
          top: "-9999px",
          left: "-9999px",
          width: "760px",
          padding: "0.8rem 0.5rem",
          "font-family": "'JetBrains Mono', 'Fira Code', 'Cascadia Code', 'SF Mono', Consolas, monospace",
          "font-size": "clamp(1rem, 2.2vw, 1.25rem)",
          "font-weight": "300",
          "line-height": "1.6",
          "letter-spacing": "-0.01em",
          "white-space": "pre-wrap",
          "word-break": "break-word",
          "overflow-wrap": "anywhere",
          "tab-size": "2",
          "box-sizing": "border-box"
        }}
      />

      {/* Google Fonts Import: JetBrains Mono for Code Input, Syne for Thin Logo, Outfit for UI, Space Grotesk for Tech Badges */}
      <link rel="preconnect" href="https://fonts.googleapis.com" />
      <link rel="preconnect" href="https://fonts.gstatic.com" crossorigin="anonymous" />
      <link href="https://fonts.googleapis.com/css2?family=JetBrains+Mono:wght@300;400;500;600&family=Outfit:wght@200;300;400;500;600&family=Space+Grotesk:wght@300;400;500&family=Syne:wght@300;400;500;600&display=swap" rel="stylesheet" />

      {/* Dual Fixed Background Layers for Buttery Smooth Gradient Crossfade (Extended 160px past all edges for full-bleed iOS Safari) */}
      <div
        id="bg-gradient-light"
        style={{
          position: "fixed",
          top: "-160px",
          left: "-40px",
          right: "-40px",
          bottom: "-160px",
          "z-index": 0,
          "pointer-events": "none",
          background: props.themeBgLight(),
          opacity: props.isDarkMode() ? 0 : 1,
          transition: "opacity 0.28s cubic-bezier(0.16, 1, 0.3, 1)",
          "will-change": "opacity"
        }}
      />
      <div
        id="bg-gradient-dark"
        style={{
          position: "fixed",
          top: "-160px",
          left: "-40px",
          right: "-40px",
          bottom: "-160px",
          "z-index": 0,
          "pointer-events": "none",
          background: props.themeBgDark(),
          opacity: props.isDarkMode() ? 1 : 0,
          transition: "opacity 0.28s cubic-bezier(0.16, 1, 0.3, 1)",
          "will-change": "opacity"
        }}
      />
    </>
  );
}

export interface ScannerHeaderLogoProps {
  isDarkMode: Accessor<boolean>;
  hasAudited: Accessor<boolean>;
  showLandingPage: Accessor<boolean>;
  toggleLandingPage: () => void;
  onHeaderRef: (el: HTMLElement) => void;
}

export function ScannerHeaderLogo(props: ScannerHeaderLogoProps) {
  return (
    <header
      ref={props.onHeaderRef}
      style={{
        "padding-bottom": "1.25rem",
        "margin-bottom": props.hasAudited() ? "2.25rem" : "0",
        position: "relative",
        display: "flex",
        "justify-content": "center",
        "align-items": "center",
        width: "100%"
      }}
    >
      {/* Accessible Semantic Page Heading (Single H1 for SEO & A11y) */}
      <h1
        id="main-heading"
        style={{
          position: "absolute",
          width: "1px",
          height: "1px",
          padding: "0",
          margin: "-1px",
          overflow: "hidden",
          clip: "rect(0, 0, 0, 0)",
          "white-space": "nowrap",
          "border-width": "0"
        }}
      >
        PQCanary | Enterprise Post-Quantum Cryptographic Security Platform
      </h1>

      {/* Centered Dark-Mode Adaptive Vector SVG Logo Button (Click to morph smoothly between Landing Page & Scanner) */}
      <button
        id="btn-logo-toggle"
        type="button"
        onClick={props.toggleLandingPage}
        title={props.showLandingPage() ? "Launch Scanner Application" : "View Documentation & Architectural Overview"}
        aria-label={props.showLandingPage() ? "Launch Scanner Application" : "View Documentation & Architectural Overview"}
        style={{
          background: "transparent",
          border: "none",
          padding: "6px",
          margin: "0",
          cursor: "pointer",
          display: "inline-flex",
          "align-items": "center",
          "justify-content": "center",
          "user-select": "none",
          "-webkit-user-select": "none",
          outline: "none",
          "border-radius": "24px"
        }}
      >
        <svg
          viewBox="0 0 166.21371 287.63321"
          style={{ height: "clamp(54px, 11vw, 96px)", width: "auto", display: "block" }}
          onContextMenu={(e) => e.preventDefault()}
        >
          <g transform="translate(0,-0.04419417)">
            <g clip-path="url(#clip-1)" fill="none">
              {/* Canary Body in Amber Gold */}
              <path
                d="m 28.373364,47.09554 c 0.63691,-1.41592 1.40214,-2.77061 2.28588,-4.04707 7.34602,-10.45767 21.66131,-10.74302 31.95005,-4.81436 3.63822,1.98545 6.93938,4.50601 10.34924,6.84668 1.19926,0.8231 2.4224,1.83574 3.85297,2.20342 0.57744,0.14854 1.16821,-0.07471 1.70932,-0.31113 1.92831,-0.84199 3.76464,-1.93184 5.62117,-2.93423 2.77851,-1.51377 5.60506,-2.9373 8.47541,-4.26841 11.052206,-5.12109 23.660366,-9.12612 33.730406,-16.09248 5.27298,-3.6479 11.73673,-10.42266 16.27422,-15.1144803 2.10585,-2.17745 4.09027,-4.79221 6.3678,-6.79998 1.0768,-0.92742003 2.01137,-1.55446003 3.46156,-1.70219003 6.34129,-0.64563 9.20358,3.90680003 11.42575,8.99414003 0.41308,0.9481303 1.32128,2.0755403 1.78124,3.0436503 0.18896,0.39272 0.31494,0.8124 0.375,1.24409 0.80566,5.60845 -4.70213,7.85112 -8.3364,10.70845 -5.77,4.53516 -11.72047,9.52295 -16.19878,15.37192 -3.64305,4.75811 -6.25281,10.62671 -8.65647,16.09087 -4.85887,11.23271 -8.53225,22.32144 -15.93437,32.24048 -0.0596,2.23447 -0.007,4.60942 -0.75586,6.74004 -0.58432,1.66289 -2.03627,2.82686 -2.97816,4.22622 -0.60337,0.89634 -1.35146,2.69282 -1.78828,3.73052 -1.94501,4.66582 -3.84696,9.34922 -5.70599,14.0499 -0.91596,2.3376 -2.01664,4.74961 -2.66938,7.16865 -0.15337,0.56836 -0.43769,1.63975 -0.18999,2.21338 0.61201,1.4168 7.60237,2.81675 9.81618,8.2519 -4.68207,-1.70596 -9.52058,-2.94771 -14.445506,-3.70737 -2.76108,-0.40752 -5.71317,-0.64248 -8.49988,-0.86104 -0.37324,-0.0293 -0.53349,-0.4957 -0.69492,-0.81724 3.27802,-3.52515 7.08821,-1.04312 9.19553,-6.22954 2.938316,-7.26855 5.689286,-14.65811 8.480096,-21.97969 0.5562,-1.45898 0.0644,-3.51782 -1.08061,-2.96265 -6.670726,3.2332 -13.079836,4.70684 -20.236746,6.04585 -1.09658,1.42515 -2.44848,2.72915 -3.4746,4.1877 -1.40288,1.99468 -9.9946,16.20718 -9.89294,17.59878 0.01816,0.24756 0.2373,0.43066 0.42788,0.56602 2.03554,1.44478 4.17333,0.7667 5.71888,3.64307 -0.70415,0.1522 -1.52534,0.2127 -2.24824,0.27056 -7.22898,0.57832 -14.0355,2.24575 -20.83983,4.70244 -0.58887,-4.44419 6.26731,-6.35977 9.01667,-7.78682 2.34111,-1.21509 5.78538,-8.04492 7.13611,-10.55215 1.48886,-2.76387 5.2494,-8.32734 5.99837,-10.85537 -0.20713,-0.93047 -0.27085,-1.27661 -0.68877,-2.15493 -21.97464,-5.0124 -36.18431,-16.65688 -45.54287,-37.15942 -0.80903,-1.77246 -2.46679,-7.51626 -3.70487,-8.55483 -2.40541,-2.01812 -13.81894,-3.93545 -17.67507,-5.74849 14.47999,-4.272258 12.90922,-3.13184 18.78879,-4.68486 z"
                fill="#FBBF24"
              />
              {/* Quantum Orbital Ring & Nodes - Adaptive Fill (#1A1A1A in Light Mode, #FFFFFF in Dark Mode) */}
              <g transform="translate(1.2427176,-5.0451801)" fill={props.isDarkMode() ? "#FFFFFF" : "#1A1A1A"}>
                <circle cx="6.3101478" cy="211.2565" r="6" fill={props.isDarkMode() ? "#FFFFFF" : "#1A1A1A"} />
                <circle cx="42.321045" cy="225.22034" r="6" fill={props.isDarkMode() ? "#FFFFFF" : "#1A1A1A"} />
                <circle cx="122" cy="225" r="6" fill={props.isDarkMode() ? "#FFFFFF" : "#1A1A1A"} />
                <circle cx="157.62004" cy="211.2565" r="6" fill={props.isDarkMode() ? "#FFFFFF" : "#1A1A1A"} />
                <circle cx="81.925987" cy="135.59985" r="6" fill={props.isDarkMode() ? "#FFFFFF" : "#1A1A1A"} />
                <circle cx="81.925987" cy="286.73764" r="6" fill={props.isDarkMode() ? "#FFFFFF" : "#1A1A1A"} />
                <path
                  fill={props.isDarkMode() ? "#FFFFFF" : "#1A1A1A"}
                  d="m 79.925781,135.08398 v 152.34571 h 4 V 135.08398 Z m 2.000206,1.1e-4 v 152.34482 m -2.06e-4,-154.17305 c -12.110264,0 -22.696141,9.20271 -30.158203,23.32812 -7.462062,14.12542 -11.992187,33.40252 -11.992187,54.67579 0,21.27326 4.530125,40.55231 11.992187,54.67773 7.462062,14.12542 18.047939,23.32617 30.158203,23.32617 12.110265,0 22.698099,-9.20075 30.160159,-23.32617 7.46206,-14.12542 11.99023,-33.40447 11.99023,-54.67773 0,-21.27327 -4.52817,-40.55037 -11.99023,-54.67579 -7.46206,-14.12541 -18.049894,-23.32812 -30.160159,-23.32812 z m 0,4 c 10.064243,0 19.553489,7.81289 26.623049,21.19531 7.06956,13.38243 11.52734,32.10631 11.52734,52.8086 0,20.70228 -4.45778,39.42617 -11.52734,52.80859 -7.06956,13.38242 -16.558806,21.19531 -26.623049,21.19531 -10.064243,0 -19.553487,-7.81289 -26.623047,-21.19531 -7.06956,-13.38242 -11.527343,-32.10631 -11.527343,-52.80859 0,-20.70229 4.457783,-39.42617 11.527343,-52.8086 7.06956,-13.38242 16.558804,-21.19531 26.623047,-21.19531 z m 0,55.58594 c -21.10709,0 -40.211081,1.83876 -54.171875,4.85351 -6.980397,1.50738 -12.668071,3.29264 -16.777343,5.39063 -2.0546368,1.04899 -3.724509,2.17122 -4.9707036,3.48633 -1.2461946,1.3151 -2.09375,2.92473 -2.09375,4.68359 0,1.75886 0.8475554,3.36849 2.09375,4.68359 1.2461946,1.3151 2.9160668,2.43929 4.9707036,3.48828 4.109272,2.09799 9.796946,3.88325 16.777343,5.39063 13.960794,3.01475 33.064785,4.85351 54.171875,4.85351 21.107089,0 40.211079,-1.83876 54.171879,-4.85351 6.98039,-1.50738 12.66807,-3.29264 16.77734,-5.39063 2.05464,-1.04899 3.72451,-2.17318 4.9707,-3.48828 1.2462,-1.3151 2.09375,-2.92473 2.09375,-4.68359 0,-1.75886 -0.84755,-3.36849 -2.09375,-4.68359 -1.24619,-1.31511 -2.91606,-2.43734 -4.9707,-3.48633 -4.10927,-2.09799 -9.79695,-3.88325 -16.77734,-5.39063 -13.9608,-3.01475 -33.06479,-4.85351 -54.171879,-4.85351 z m 0,4 c 20.873679,0 39.777659,1.83752 53.328129,4.76367 6.77523,1.46307 12.21908,3.21333 15.80273,5.04297 1.79183,0.91481 3.10779,1.85378 3.88672,2.67578 0.77892,0.82199 0.99609,1.42412 0.99609,1.93164 0,0.50752 -0.21717,1.1116 -0.99609,1.93359 -0.77893,0.822 -2.09489,1.76097 -3.88672,2.67578 -3.58365,1.82964 -9.0275,3.5799 -15.80273,5.04297 -13.55047,2.92615 -32.45445,4.76367 -53.328129,4.76367 -20.87368,0 -39.775704,-1.83752 -53.326172,-4.76367 -6.775233,-1.46307 -12.219082,-3.21333 -15.802734,-5.04297 -1.791826,-0.91481 -3.1097465,-1.85378 -3.8886719,-2.67578 -0.7789254,-0.82199 -0.9960937,-1.42607 -0.9960937,-1.93359 0,-0.50752 0.2171683,-1.10965 0.9960937,-1.93164 0.7789254,-0.822 2.0968459,-1.76097 3.8886719,-2.67578 3.583652,-1.82964 9.027501,-3.5799 15.802734,-5.04297 13.550468,-2.92615 32.452492,-4.76367 53.326172,-4.76367 z m 0,-63.58594 c -43.054521,0 -77.9999997,34.94548 -77.9999997,78 0,43.05452 34.9454787,78 77.9999997,78 43.054519,0 77.999999,-34.94548 77.999999,-78 0,-43.05452 -34.94548,-78 -77.999999,-78 z m 0,4 c 40.892759,0 73.999999,33.10724 73.999999,74 0,40.89276 -33.10724,74 -73.999999,74 -40.89276,0 -73.9999997,-33.10724 -73.9999998,-74 10e-8,-40.89276 33.1072398,-74 73.9999998,-74 z"
                />
              </g>
            </g>
          </g>
        </svg>
      </button>
    </header>
  );
}

export interface ScannerFloatingControlsProps {
  showLandingPage: Accessor<boolean>;
  isPageScrollable: Accessor<boolean>;
  isTopArrowVisible: Accessor<boolean>;
  isBottomArrowVisible: Accessor<boolean>;
  isSidebarOpen: Accessor<boolean>;
  setIsSidebarOpen: (open: boolean) => void;
  isMobileDevice: Accessor<boolean>;
  themeSubTextColor: Accessor<string>;
  scrollToTop: () => void;
  scrollToReport: () => void;
}

export function ScannerFloatingControls(props: ScannerFloatingControlsProps) {
  return (
    <>
      {/* Dual Navigation Arrows (Fixed at Bottom-Right for Scrollable Content) */}
      <div
        id="nav-arrows-container"
        aria-label="Snippet navigation"
        style={{
          position: "fixed",
          bottom: "max(clamp(1.25rem, 3.5vw, 2.25rem), calc(env(safe-area-inset-bottom, 0px) + 0.75rem))",
          right: "max(clamp(1rem, 3.5vw, 3.5rem), calc(env(safe-area-inset-right, 0px) + 0.75rem))",
          "z-index": 95,
          display: "flex",
          "flex-direction": "column",
          gap: "0.4rem",
          opacity: (!props.showLandingPage() && props.isPageScrollable()) ? 1 : 0,
          "pointer-events": (!props.showLandingPage() && props.isPageScrollable()) ? "auto" : "none",
          transition: "opacity 0.35s cubic-bezier(0.16, 1, 0.3, 1)"
        }}
      >
        <div style={{ width: "42px", height: "42px", display: "flex", "align-items": "center", "justify-content": "center" }}>
          <button
            id="btn-nav-scroll-top"
            aria-label="Scroll to top of page"
            title="Scroll to top"
            onClick={props.scrollToTop}
            class={`pq-nav-arrow-btn ${!props.isTopArrowVisible() ? "pq-arrow-hidden" : ""}`}
            style={{
              width: "42px",
              height: "42px",
              background: "transparent",
              color: props.themeSubTextColor(),
              border: "none",
              padding: "0",
              cursor: "pointer",
              display: "flex",
              "align-items": "center",
              "justify-content": "center",
              "border-radius": "12px",
              outline: "none"
            }}
          >
            <svg width="22" height="22" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
              <path d="M18 15l-6-6-6 6" />
            </svg>
          </button>
        </div>

        <div style={{ width: "42px", height: "42px", display: "flex", "align-items": "center", "justify-content": "center" }}>
          <button
            id="btn-nav-scroll-analysis"
            aria-label="Scroll to analysis section"
            title="Scroll to analysis"
            onClick={props.scrollToReport}
            class={`pq-nav-arrow-btn ${!props.isBottomArrowVisible() ? "pq-arrow-hidden" : ""}`}
            style={{
              width: "42px",
              height: "42px",
              background: "transparent",
              color: props.themeSubTextColor(),
              border: "none",
              padding: "0",
              cursor: "pointer",
              display: "flex",
              "align-items": "center",
              "justify-content": "center",
              "border-radius": "12px",
              outline: "none"
            }}
          >
            <svg width="22" height="22" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
              <path d="M6 9l6 6 6-6" />
            </svg>
          </button>
        </div>
      </div>

      {/* Minimalist 2-Line Burger Menu Button (Fixed at Top-Right, Only visible in Scanner interface) */}
      <button
        id="btn-toggle-menu"
        class={props.showLandingPage() ? "pq-btn-hidden" : ""}
        onClick={(e) => {
          e.stopPropagation();
          props.setIsSidebarOpen(!props.isSidebarOpen());
        }}
        title={props.isSidebarOpen() ? "Close Menu" : (props.isMobileDevice() ? "Open Menu (Settings & Rules)" : "Open Menu (Settings, Rules & Fleet Mesh)")}
        aria-label={props.isMobileDevice() ? "Toggle navigation menu (Settings & Rules)" : "Toggle navigation menu (Settings, Rules & Fleet Mesh)"}
        style={{
          position: "fixed",
          top: "max(clamp(1.25rem, 3.5vw, 2.25rem), calc(env(safe-area-inset-top, 0px) + 0.75rem))",
          right: "max(clamp(1rem, 3.5vw, 3.5rem), calc(env(safe-area-inset-right, 0px) + 0.75rem))",
          "z-index": 100,
          width: "42px",
          height: "42px",
          background: "transparent",
          color: props.isSidebarOpen() ? "#F59E0B" : props.themeSubTextColor(),
          border: "none",
          padding: "0",
          cursor: "pointer",
          display: props.showLandingPage() ? "none" : "flex",
          "align-items": "center",
          "justify-content": "center",
          "border-radius": "12px",
          outline: "none",
          opacity: props.showLandingPage() ? 0 : 1,
          "pointer-events": props.showLandingPage() ? "none" : "auto",
          transition: "opacity 0.25s cubic-bezier(0.16, 1, 0.3, 1), color 0.2s ease"
        }}
      >
        <svg width="22" height="22" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round">
          <line x1="4" y1="8" x2="20" y2="8" />
          <line x1="4" y1="16" x2="20" y2="16" />
        </svg>
      </button>
    </>
  );
}


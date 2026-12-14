import { MetaProvider } from "@solidjs/meta";
import { Router } from "@solidjs/router";
import { FileRoutes } from "@solidjs/start/router";
import { Suspense, onMount } from "solid-js";
import "./app.css";

export default function App() {
  onMount(() => {
    // Production PWA Service Worker Registration
    if (typeof window !== "undefined" && "serviceWorker" in navigator) {
      const registerSW = () => {
        navigator.serviceWorker
          .register("/sw.js", { scope: "/" })
          .then((registration) => {
            console.log("PQCanary PWA: Service Worker registered with scope:", registration.scope);
          })
          .catch((error) => {
            console.warn("PQCanary PWA: Service Worker registration failed:", error);
          });
      };

      if (document.readyState === "complete") {
        registerSW();
      } else {
        window.addEventListener("load", registerSW);
      }
    }
  });

  return (
    <Router
      root={(props) => (
        <MetaProvider>
          <a href="#main-content" class="skip-link" style="position:absolute; left:-9999px; z-index:999; padding:1em; background-color:#000; color:#fff; text-decoration:none;">
            Skip to main content
          </a>
          <Suspense fallback={<div>Loading PQCanary Engine...</div>}>
            {props.children}
          </Suspense>
        </MetaProvider>
      )}
    >
      <FileRoutes />
    </Router>
  );
}

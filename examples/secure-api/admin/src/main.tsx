import * as React from "react";
import { createRoot } from "react-dom/client";

import App from "./App";
import { ThemeProvider } from "./components/ThemeProvider";
import { I18nProvider } from "./lib/i18n";
import { ToastProvider } from "./components/Toast";
import "./index.css";

const container = document.getElementById("root");
if (!container) {
  throw new Error("Admin root element is missing");
}

createRoot(container).render(
  <React.StrictMode>
    <I18nProvider>
      <ThemeProvider>
        <ToastProvider>
          <App />
        </ToastProvider>
      </ThemeProvider>
    </I18nProvider>
  </React.StrictMode>,
);

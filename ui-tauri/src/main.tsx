import React from "react";
import ReactDOM from "react-dom/client";
import { AlertPopup } from "./AlertPopup";
import { App } from "./App";
import "./styles.css";

const isPopup =
  typeof window !== "undefined" &&
  new URLSearchParams(window.location.search).get("popup") === "alert";

ReactDOM.createRoot(document.getElementById("root")!).render(
  <React.StrictMode>{isPopup ? <AlertPopup /> : <App />}</React.StrictMode>
);

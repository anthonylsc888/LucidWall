import {
  createContext,
  useCallback,
  useContext,
  useEffect,
  useId,
  useState,
  type HTMLAttributes,
  type ReactNode,
} from "react";
import { createPortal } from "react-dom";

interface DialogContextValue {
  open: boolean;
  setOpen: (open: boolean) => void;
  titleId: string;
  descId: string;
}

const DialogContext = createContext<DialogContextValue | null>(null);

function useDialog() {
  const ctx = useContext(DialogContext);
  if (!ctx) throw new Error("Dialog components must be used inside <Dialog>");
  return ctx;
}

export interface DialogProps {
  open?: boolean;
  defaultOpen?: boolean;
  onOpenChange?: (open: boolean) => void;
  children: ReactNode;
}

/**
 * Centered modal dialog with backdrop blur, Escape dismissal,
 * outside-click closing, header, description, footer and close button (exact LucidUI component).
 */
export function Dialog({
  open: controlledOpen,
  defaultOpen = false,
  onOpenChange,
  children,
}: DialogProps) {
  const [uncontrolledOpen, setUncontrolledOpen] = useState(defaultOpen);
  const isControlled = controlledOpen !== undefined;
  const open = isControlled ? controlledOpen : uncontrolledOpen;
  const titleId = useId();
  const descId = useId();

  const setOpen = useCallback(
    (next: boolean) => {
      if (!isControlled) setUncontrolledOpen(next);
      onOpenChange?.(next);
    },
    [isControlled, onOpenChange]
  );

  useEffect(() => {
    if (!open) return;
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === "Escape") setOpen(false);
    };
    document.addEventListener("keydown", onKeyDown);
    return () => document.removeEventListener("keydown", onKeyDown);
  }, [open, setOpen]);

  return (
    <DialogContext.Provider value={{ open, setOpen, titleId, descId }}>
      {children}
    </DialogContext.Provider>
  );
}

export interface DialogContentProps extends HTMLAttributes<HTMLDivElement> {
  size?: "sm" | "md" | "lg";
  showClose?: boolean;
  closeOnOutsideClick?: boolean;
  portal?: boolean;
}

export function DialogContent({
  size = "md",
  showClose = true,
  closeOnOutsideClick = true,
  portal = true,
  className,
  children,
  ...rest
}: DialogContentProps) {
  const { open, setOpen, titleId, descId } = useDialog();
  if (!open) return null;

  const overlay = (
    <div
      className="lucid-dialog-backdrop"
      data-slot="dialog-backdrop"
      onMouseDown={(e) => {
        if (closeOnOutsideClick && e.target === e.currentTarget) {
          setOpen(false);
        }
      }}
    >
      <div
        {...rest}
        role="dialog"
        aria-modal="true"
        aria-labelledby={titleId}
        aria-describedby={descId}
        data-slot="dialog-content"
        className={["lucid-dialog-panel", `lucid-dialog-panel--${size}`, className]
          .filter(Boolean)
          .join(" ")}
      >
        {showClose && (
          <button
            type="button"
            className="lucid-dialog-close"
            aria-label="Fermer"
            onClick={() => setOpen(false)}
          >
            <svg
              viewBox="0 0 24 24"
              width="16"
              height="16"
              fill="none"
              stroke="currentColor"
              strokeWidth="2"
              strokeLinecap="round"
              strokeLinejoin="round"
              aria-hidden="true"
            >
              <path d="M18 6 6 18" />
              <path d="m6 6 12 12" />
            </svg>
          </button>
        )}
        {children}
      </div>
    </div>
  );

  if (portal && typeof document !== "undefined") {
    return createPortal(overlay, document.body);
  }
  return overlay;
}

export function DialogHeader({
  className,
  children,
  ...rest
}: HTMLAttributes<HTMLDivElement>) {
  return (
    <div {...rest} className={["lucid-dialog-header", className].filter(Boolean).join(" ")}>
      {children}
    </div>
  );
}

export function DialogTitle({
  className,
  children,
  ...rest
}: HTMLAttributes<HTMLHeadingElement>) {
  const { titleId } = useDialog();
  return (
    <h2 {...rest} id={titleId} className={["lucid-dialog-title", className].filter(Boolean).join(" ")}>
      {children}
    </h2>
  );
}

export function DialogDescription({
  className,
  children,
  ...rest
}: HTMLAttributes<HTMLParagraphElement>) {
  const { descId } = useDialog();
  return (
    <p {...rest} id={descId} className={["lucid-dialog-desc", className].filter(Boolean).join(" ")}>
      {children}
    </p>
  );
}

export function DialogFooter({
  className,
  children,
  ...rest
}: HTMLAttributes<HTMLDivElement>) {
  return (
    <div {...rest} className={["lucid-dialog-footer", className].filter(Boolean).join(" ")}>
      {children}
    </div>
  );
}

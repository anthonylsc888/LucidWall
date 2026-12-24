export interface SwitchProps {
  checked: boolean;
  onChange: (checked: boolean) => void;
  label?: string;
  description?: string;
  size?: "sm" | "md";
  disabled?: boolean;
  invalid?: boolean;
  className?: string;
}

/**
 * Smooth sliding on/off Switch for instant settings (exact LucidUI component).
 */
export function Switch({
  checked,
  onChange,
  label,
  description,
  size = "md",
  disabled = false,
  invalid = false,
  className,
}: SwitchProps) {
  return (
    <label
      className={[
        "lucid-check-wrap",
        disabled ? "is-disabled" : "",
        invalid ? "is-invalid" : "",
        className,
      ]
        .filter(Boolean)
        .join(" ")}
    >
      <button
        type="button"
        role="switch"
        aria-checked={checked}
        disabled={disabled}
        className={["lucid-switch", `lucid-switch--${size}`, checked ? "is-checked" : ""]
          .filter(Boolean)
          .join(" ")}
        onClick={() => {
          if (!disabled) onChange(!checked);
        }}
      >
        <span className="lucid-switch-thumb" aria-hidden="true" />
      </button>

      {(label || description) && (
        <span className="lucid-check-text">
          {label && <span className="lucid-check-label">{label}</span>}
          {description && <span className="lucid-check-desc">{description}</span>}
        </span>
      )}
    </label>
  );
}

import type { HTMLAttributes } from "react";

export interface SkeletonProps extends HTMLAttributes<HTMLDivElement> {
  circle?: boolean;
  width?: number | string;
  height?: number | string;
}

/**
 * Muted pulsing placeholder block to reserve layout space while loading.
 */
export function Skeleton({
  circle = false,
  width,
  height,
  style,
  className,
  ...rest
}: SkeletonProps) {
  return (
    <div
      {...rest}
      aria-hidden="true"
      data-slot="skeleton"
      className={["lucid-skeleton", circle ? "lucid-skeleton--circle" : "", className]
        .filter(Boolean)
        .join(" ")}
      style={{
        width: typeof width === "number" ? `${width}px` : width,
        height: typeof height === "number" ? `${height}px` : height,
        ...style,
      }}
    />
  );
}

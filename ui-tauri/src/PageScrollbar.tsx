import { useEffect, useRef, useState } from "react";

export function PageScrollbar() {
  const thumbRef = useRef<HTMLDivElement>(null);
  const hideTimerRef = useRef<number | null>(null);
  const dragRef = useRef<{ startY: number; startScroll: number; ratio: number } | null>(null);

  const [visible, setVisible] = useState(false);
  const [dragging, setDragging] = useState(false);
  const [thumbHeight, setThumbHeight] = useState(0);
  const [thumbTop, setThumbTop] = useState(0);

  useEffect(() => {
    const update = (show = false) => {
      const doc = document.documentElement;
      const scrollHeight = doc.scrollHeight;
      const clientHeight = window.innerHeight;
      const maxScroll = scrollHeight - clientHeight;

      if (maxScroll <= 1) {
        setThumbHeight(0);
        setVisible(false);
        return;
      }

      const ratio = clientHeight / scrollHeight;
      const h = Math.max(36, Math.round(clientHeight * ratio));
      const maxTop = clientHeight - h - 8;
      const progress = Math.min(1, Math.max(0, window.scrollY / maxScroll));
      setThumbHeight(h);
      setThumbTop(4 + Math.round(progress * maxTop));

      if (show) {
        setVisible(true);
        if (hideTimerRef.current !== null) window.clearTimeout(hideTimerRef.current);
        hideTimerRef.current = window.setTimeout(() => {
          if (!dragRef.current) setVisible(false);
        }, 900);
      }
    };

    const onScroll = () => update(true);
    const onResize = () => update(false);

    update(false);
    window.addEventListener("scroll", onScroll, { passive: true });
    window.addEventListener("resize", onResize);
    return () => {
      window.removeEventListener("scroll", onScroll);
      window.removeEventListener("resize", onResize);
      if (hideTimerRef.current !== null) window.clearTimeout(hideTimerRef.current);
    };
  }, []);

  useEffect(() => {
    const onMove = (e: MouseEvent) => {
      if (!dragRef.current) return;
      const deltaY = e.clientY - dragRef.current.startY;
      window.scrollTo({
        top: dragRef.current.startScroll + deltaY * dragRef.current.ratio,
      });
    };
    const onUp = () => {
      if (!dragRef.current) return;
      dragRef.current = null;
      setDragging(false);
    };
    window.addEventListener("mousemove", onMove);
    window.addEventListener("mouseup", onUp);
    return () => {
      window.removeEventListener("mousemove", onMove);
      window.removeEventListener("mouseup", onUp);
    };
  }, []);

  const onThumbMouseDown = (e: React.MouseEvent) => {
    e.preventDefault();
    const doc = document.documentElement;
    const maxScroll = doc.scrollHeight - window.innerHeight;
    const maxTop = window.innerHeight - thumbHeight - 8;
    if (maxTop <= 0 || maxScroll <= 0) return;
    dragRef.current = {
      startY: e.clientY,
      startScroll: window.scrollY,
      ratio: maxScroll / maxTop,
    };
    setDragging(true);
    setVisible(true);
  };

  if (thumbHeight === 0) return null;

  return (
    <div
      className={`lucid-page-scrollbar ${visible ? "is-visible" : ""} ${
        dragging ? "is-dragging" : ""
      }`}
      aria-hidden="true"
    >
      <div
        ref={thumbRef}
        className="lucid-page-scrollbar-thumb"
        style={{ height: thumbHeight, transform: `translateY(${thumbTop}px)` }}
        onMouseDown={onThumbMouseDown}
      />
    </div>
  );
}

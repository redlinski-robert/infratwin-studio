import { useCallback, useEffect, useLayoutEffect, useRef, useState } from 'react';
import { createPortal } from 'react-dom';
import { ArrowUpRight, GripHorizontal, HelpCircle, Pin, SlidersHorizontal, X } from 'lucide-react';
import type { ConfidenceLevel } from '../utils/format';

export interface HelpActionLink {
  label: string;
  detail?: string;
  onClick: () => void;
}

export interface ModelHelpPopoverProps {
  title: string;
  confidence?: {
    level: ConfidenceLevel;
    badgeText: string;
  };
  summary: string;
  modelMechanics?: string[];
  accuracyFactors?: string[];
  whereToSet?: string;
  actions?: HelpActionLink[];
}

const VIEWPORT_MARGIN = 12;

export function ModelHelpPopover({
  title,
  confidence,
  summary,
  modelMechanics = [],
  accuracyFactors = [],
  whereToSet,
  actions = [],
}: ModelHelpPopoverProps) {
  const [open, setOpen] = useState(false);
  const [coords, setCoords] = useState<{ top: number; left: number }>({ top: 0, left: 0 });
  const [positioned, setPositioned] = useState(false);
  const [pinned, setPinned] = useState(false);
  const [dragging, setDragging] = useState(false);

  const btnRef = useRef<HTMLButtonElement | null>(null);
  const popRef = useRef<HTMLDivElement | null>(null);
  const draggedRef = useRef(false);
  const dragOffsetRef = useRef<{ dx: number; dy: number }>({ dx: 0, dy: 0 });

  const clampToViewport = useCallback((left: number, top: number) => {
    const pop = popRef.current;
    const popW = pop ? pop.offsetWidth : 360;
    const popH = pop ? pop.offsetHeight : 320;
    const maxLeft = Math.max(VIEWPORT_MARGIN, window.innerWidth - popW - VIEWPORT_MARGIN);
    const maxTop = Math.max(VIEWPORT_MARGIN, window.innerHeight - popH - VIEWPORT_MARGIN);
    return {
      left: Math.min(Math.max(VIEWPORT_MARGIN, left), maxLeft),
      top: Math.min(Math.max(VIEWPORT_MARGIN, top), maxTop),
    };
  }, []);

  const updatePosition = useCallback(() => {
    const btn = btnRef.current;
    const pop = popRef.current;
    if (!btn || !pop) return;

    // If user manually dragged the floating window, only keep it clamped on window resize
    if (draggedRef.current) {
      setCoords((prev) => clampToViewport(prev.left, prev.top));
      setPositioned(true);
      return;
    }

    const rect = btn.getBoundingClientRect();
    const popRect = pop.getBoundingClientRect();
    const popW = popRect.width || 360;
    const popH = popRect.height || 320;
    const vw = window.innerWidth;
    const vh = window.innerHeight;

    // Horizontal flip + shift: prefer right of trigger, flip left if overflow, else clamp inside viewport
    let left = rect.right + 10;
    if (left + popW > vw - VIEWPORT_MARGIN) {
      const leftCandidate = rect.left - popW - 10;
      if (leftCandidate >= VIEWPORT_MARGIN) {
        left = leftCandidate;
      } else {
        left = Math.max(VIEWPORT_MARGIN, vw - popW - VIEWPORT_MARGIN);
      }
    }

    // Vertical flip + shift: ensure the ENTIRE popover is visible even near the bottom edge
    let top = rect.top - 12;
    if (top + popH > vh - VIEWPORT_MARGIN) {
      // Try aligning bottom of popover with bottom of trigger (opens upward)
      const upwardTop = rect.bottom - popH + 8;
      if (upwardTop >= VIEWPORT_MARGIN) {
        top = upwardTop;
      } else {
        // Shift up to fit completely inside viewport
        top = Math.max(VIEWPORT_MARGIN, vh - popH - VIEWPORT_MARGIN);
      }
    }
    if (top < VIEWPORT_MARGIN) {
      top = VIEWPORT_MARGIN;
    }

    setCoords({ top: Math.round(top), left: Math.round(left) });
    setPositioned(true);
  }, [clampToViewport]);

  // Measure actual rendered size before paint so it never clips at the bottom or flashes
  useLayoutEffect(() => {
    if (!open) {
      setPositioned(false);
      draggedRef.current = false;
      setPinned(false);
      setDragging(false);
      return;
    }
    updatePosition();
    const raf = requestAnimationFrame(updatePosition);
    const pop = popRef.current;
    let ro: ResizeObserver | null = null;
    if (pop && typeof ResizeObserver !== 'undefined') {
      ro = new ResizeObserver(() => {
        if (!draggedRef.current) updatePosition();
      });
      ro.observe(pop);
    }
    return () => {
      cancelAnimationFrame(raf);
      ro?.disconnect();
    };
  }, [open, updatePosition]);

  useEffect(() => {
    if (!open) return;

    const onKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape') setOpen(false);
    };
    const onClickOutside = (e: MouseEvent) => {
      if (pinned) return;
      const target = e.target as Node;
      if (
        popRef.current &&
        !popRef.current.contains(target) &&
        btnRef.current &&
        !btnRef.current.contains(target)
      ) {
        setOpen(false);
      }
    };
    const onResize = () => updatePosition();
    const onScroll = (e: Event) => {
      // Ignore scrolling inside the popover itself or when manually dragged/pinned
      if (draggedRef.current || pinned) return;
      if (popRef.current && e.target instanceof Node && popRef.current.contains(e.target)) return;
      updatePosition();
    };

    window.addEventListener('keydown', onKey);
    window.addEventListener('mousedown', onClickOutside);
    window.addEventListener('resize', onResize);
    window.addEventListener('scroll', onScroll, true);
    return () => {
      window.removeEventListener('keydown', onKey);
      window.removeEventListener('mousedown', onClickOutside);
      window.removeEventListener('resize', onResize);
      window.removeEventListener('scroll', onScroll, true);
    };
  }, [open, pinned, updatePosition]);

  // Pointer drag handlers for moving the popover smoothly anywhere in the viewport
  useEffect(() => {
    if (!dragging) return;
    const onPointerMove = (e: PointerEvent) => {
      const next = clampToViewport(
        e.clientX - dragOffsetRef.current.dx,
        e.clientY - dragOffsetRef.current.dy
      );
      setCoords({ top: Math.round(next.top), left: Math.round(next.left) });
    };
    const onPointerUp = () => {
      setDragging(false);
    };
    window.addEventListener('pointermove', onPointerMove);
    window.addEventListener('pointerup', onPointerUp);
    window.addEventListener('pointercancel', onPointerUp);
    return () => {
      window.removeEventListener('pointermove', onPointerMove);
      window.removeEventListener('pointerup', onPointerUp);
      window.removeEventListener('pointercancel', onPointerUp);
    };
  }, [dragging, clampToViewport]);

  const handleHeaderPointerDown = (e: React.PointerEvent<HTMLDivElement>) => {
    // Do not start dragging when clicking header action buttons (Pin / Close)
    if ((e.target as HTMLElement).closest('button')) return;
    e.preventDefault();
    const pop = popRef.current;
    if (!pop) return;
    const rect = pop.getBoundingClientRect();
    dragOffsetRef.current = {
      dx: e.clientX - rect.left,
      dy: e.clientY - rect.top,
    };
    draggedRef.current = true;
    setPinned(true);
    setDragging(true);
  };

  return (
    <>
      <button
        ref={btnRef}
        type="button"
        className={`help-trigger-btn${open ? ' help-trigger-active' : ''}`}
        title={`Wyjaśnienie modelu: ${title}`}
        aria-label={`Wyjaśnienie parametru: ${title}`}
        onClick={(e) => {
          e.preventDefault();
          e.stopPropagation();
          setOpen((v) => !v);
        }}
      >
        <HelpCircle size={13} />
      </button>
      {open &&
        createPortal(
          <div
            ref={popRef}
            className={`help-popover${dragging ? ' is-dragging' : ''}${pinned ? ' is-pinned' : ''}`}
            style={{
              top: coords.top,
              left: coords.left,
              visibility: positioned ? 'visible' : 'hidden',
            }}
            role="dialog"
            aria-label={title}
          >
            <div
              className="help-popover-head help-popover-drag-handle"
              onPointerDown={handleHeaderPointerDown}
              title="Przeciągnij, aby przesunąć okienko"
            >
              <span className="help-popover-title-wrap">
                <GripHorizontal size={13} className="help-popover-grip" />
                <strong>{title}</strong>
              </span>
              <div className="help-popover-head-btns">
                <button
                  type="button"
                  className={`icon-btn${pinned ? ' help-pin-active' : ''}`}
                  style={{ width: 22, height: 22 }}
                  onClick={() => setPinned((v) => !v)}
                  title={
                    pinned
                      ? 'Przypięte (nie zamyka się przy kliknięciu obok — kliknij, aby odpiąć)'
                      : 'Przypnij okienko (pozostanie otwarte podczas pracy obok)'
                  }
                  aria-label="Przypnij lub odepnij okienko"
                >
                  <Pin size={12} />
                </button>
                <button
                  type="button"
                  className="icon-btn"
                  style={{ width: 22, height: 22 }}
                  onClick={() => setOpen(false)}
                  aria-label="Zamknij wyjaśnienie"
                >
                  <X size={13} />
                </button>
              </div>
            </div>

            {confidence && (
              <div className={`confidence-pill confidence-${confidence.level}`}>
                <span className="confidence-dot" />
                <span>{confidence.badgeText}</span>
              </div>
            )}

            <p className="help-popover-summary">{summary}</p>

            {modelMechanics.length > 0 && (
              <div className="help-popover-section">
                <div className="help-popover-sec-title">Jak to działa w przyjętym modelu</div>
                <ul>
                  {modelMechanics.map((item, idx) => (
                    <li key={idx}>{item}</li>
                  ))}
                </ul>
              </div>
            )}

            {accuracyFactors.length > 0 && (
              <div className="help-popover-section">
                <div className="help-popover-sec-title">
                  Wpływ na prawdopodobieństwo prawidłowej estymacji
                </div>
                <ul>
                  {accuracyFactors.map((item, idx) => (
                    <li key={idx}>{item}</li>
                  ))}
                </ul>
              </div>
            )}

            {whereToSet && (
              <div className="help-popover-section">
                <div className="help-popover-sec-title">
                  <SlidersHorizontal size={11} style={{ verticalAlign: 'middle', marginRight: 4 }} />
                  Gdzie to ustawić
                </div>
                <p className="help-popover-where">{whereToSet}</p>
              </div>
            )}

            {actions.length > 0 && (
              <div className="help-popover-section">
                <div className="help-popover-sec-title">Przejdź bezpośrednio do ustawień</div>
                <div className="help-popover-actions">
                  {actions.map((act, idx) => (
                    <button
                      key={idx}
                      type="button"
                      className="help-action-btn"
                      onClick={(e) => {
                        e.stopPropagation();
                        setOpen(false);
                        act.onClick();
                      }}
                    >
                      <span className="help-action-text">
                        <strong>{act.label}</strong>
                        {act.detail && <small>{act.detail}</small>}
                      </span>
                      <ArrowUpRight size={13} />
                    </button>
                  ))}
                </div>
              </div>
            )}
          </div>,
          document.body
        )}
    </>
  );
}

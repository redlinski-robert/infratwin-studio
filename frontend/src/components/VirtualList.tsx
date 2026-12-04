import { useEffect, useMemo, useRef, useState, type ReactNode } from 'react';

export interface VirtualListProps<T> {
  items: readonly T[];
  rowHeight: number;
  maxHeight?: number;
  overscan?: number;
  className?: string;
  ariaLabel?: string;
  renderRow: (item: T, index: number) => ReactNode;
  getKey: (item: T, index: number) => string;
}

/**
 * INFRA-7: Lightweight zero-dependency windowed virtualization container for large lists/tables (5k-10k+ rows).
 * Renders only visible rows + overscan buffer to keep DOM nodes constant regardless of item count.
 */
export function VirtualList<T>({
  items,
  rowHeight,
  maxHeight = 520,
  overscan = 8,
  className = '',
  ariaLabel,
  renderRow,
  getKey,
}: VirtualListProps<T>) {
  const containerRef = useRef<HTMLDivElement>(null);
  const [scrollTop, setScrollTop] = useState(0);

  const totalHeight = items.length * rowHeight;
  const viewportHeight = Math.min(maxHeight, Math.max(rowHeight, totalHeight));
  const maxScrollTop = Math.max(0, totalHeight - viewportHeight);
  const clampedScrollTop = Math.min(scrollTop, maxScrollTop);

  // Clamp scroll offset whenever filtered item count shrinks so rows never disappear off-screen
  useEffect(() => {
    if (scrollTop > maxScrollTop) {
      setScrollTop(maxScrollTop);
      if (containerRef.current) {
        containerRef.current.scrollTop = maxScrollTop;
      }
    }
  }, [scrollTop, maxScrollTop]);

  const { startIndex, endIndex } = useMemo(() => {
    const start = Math.max(0, Math.floor(clampedScrollTop / rowHeight) - overscan);
    const visibleCount = Math.ceil(viewportHeight / rowHeight) + overscan * 2;
    const end = Math.min(items.length, start + visibleCount);
    return { startIndex: start, endIndex: end };
  }, [clampedScrollTop, rowHeight, viewportHeight, overscan, items.length]);

  const visibleItems = items.slice(startIndex, endIndex);

  return (
    <div
      ref={containerRef}
      className={`virtual-list-scroll ${className}`.trim()}
      role="region"
      aria-label={ariaLabel}
      style={{ maxHeight, overflowY: 'auto', position: 'relative' }}
      onScroll={(e) => setScrollTop(e.currentTarget.scrollTop)}
    >
      <div style={{ height: totalHeight, position: 'relative', width: '100%' }}>
        <div
          style={{
            position: 'absolute',
            top: startIndex * rowHeight,
            left: 0,
            right: 0,
          }}
        >
          {visibleItems.map((item, offset) => {
            const idx = startIndex + offset;
            return (
              <div
                key={getKey(item, idx)}
                className="virtual-list-row"
                style={{ height: rowHeight, overflow: 'hidden' }}
              >
                {renderRow(item, idx)}
              </div>
            );
          })}
        </div>
      </div>
    </div>
  );
}

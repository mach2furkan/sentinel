import { useEffect, useMemo, useRef, useState } from "react";
import { formatDayTime, formatNumber, formatTime, formatTimeSeconds } from "../lib/format";

export interface Series {
  key: string;
  label: string;
  color: string;
}

export type ChartPoint = { t: number } & Record<string, number | null>;

const MARGIN = { top: 8, right: 8, bottom: 22, left: 66 };
const MINUTE = 60_000;
const DAY = 86_400_000;

function useWidth() {
  const ref = useRef<HTMLDivElement>(null);
  const [width, setWidth] = useState(0);
  useEffect(() => {
    if (!ref.current) return;
    const observer = new ResizeObserver(([entry]) => setWidth(Math.floor(entry.contentRect.width)));
    observer.observe(ref.current);
    return () => observer.disconnect();
  }, []);
  return [ref, width] as const;
}

const STEPS = [1, 2, 4, 6, 8, 10];

// Picks an axis maximum whose quarter marks are round numbers.
function niceMax(value: number, base = 10): number {
  if (value <= 0) return base === 1024 ? 1024 : 1;
  const power = base ** Math.floor(Math.log(value) / Math.log(base));
  const scaled = value / power;
  if (base === 1024) {
    let step = 1;
    while (step < scaled) step *= 2;
    return step * power;
  }
  return (STEPS.find((step) => step >= scaled) ?? 10) * power;
}

function Legend({ series }: { series: Series[] }) {
  return (
    <div className="chart-legend">
      {series.map((item) => (
        <span key={item.key}>
          <i className="swatch" style={{ background: item.color }} />
          {item.label}
        </span>
      ))}
    </div>
  );
}

export function TimeChart(props: {
  points: ChartPoint[];
  series: Series[];
  format: (value: number) => string;
  height?: number;
  max?: number;
  area?: boolean;
  bytes?: boolean;
  /** A level drawn across the chart, such as the threshold a rule compares against. */
  reference?: { value: number; label: string };
  /** Moments marked with a vertical line, such as when an alert opened. */
  marks?: { t: number; label: string }[];
}) {
  const { points, series, format, height = 200 } = props;
  const reference = props.reference?.value;
  const [ref, width] = useWidth();
  const [hover, setHover] = useState<number | null>(null);

  const innerWidth = Math.max(0, width - MARGIN.left - MARGIN.right);
  const innerHeight = height - MARGIN.top - MARGIN.bottom;

  const model = useMemo(() => {
    if (points.length < 2 || innerWidth <= 0) return null;
    const start = points[0].t;
    const end = points[points.length - 1].t;
    let peak = 0;
    for (const point of points) for (const item of series) peak = Math.max(peak, point[item.key] ?? 0);
    if (reference !== undefined) peak = Math.max(peak, reference);
    const top = props.max ?? niceMax(peak * 1.1, props.bytes ? 1024 : 10);
    const x = (t: number) => MARGIN.left + ((t - start) / Math.max(1, end - start)) * innerWidth;
    const y = (value: number) => MARGIN.top + innerHeight - (Math.min(value, top) / top) * innerHeight;

    const paths = series.map((item) => {
      let line = "";
      let area = "";
      let segmentStart: number | null = null;
      let last = 0;
      points.forEach((point, index) => {
        const value = point[item.key];
        if (value === null || value === undefined) {
          if (segmentStart !== null) area += `L${x(last).toFixed(1)},${y(0)}L${x(segmentStart).toFixed(1)},${y(0)}Z`;
          segmentStart = null;
          return;
        }
        const command = segmentStart === null ? "M" : "L";
        const coords = `${x(point.t).toFixed(1)},${y(value).toFixed(1)}`;
        line += command + coords;
        area += command + coords;
        if (segmentStart === null) segmentStart = point.t;
        last = point.t;
        if (index === points.length - 1) area += `L${x(last).toFixed(1)},${y(0)}L${x(segmentStart).toFixed(1)},${y(0)}Z`;
      });
      return { ...item, line, area };
    });

    const span = end - start;
    const tickCount = Math.max(2, Math.min(6, Math.floor(innerWidth / 110)));
    const xTicks = Array.from({ length: tickCount + 1 }, (_, i) => start + (span * i) / tickCount);
    const yTicks = [0, 0.25, 0.5, 0.75, 1].map((ratio) => top * ratio);
    return { x, y, paths, xTicks, yTicks, span, start, end };
  }, [points, series, innerWidth, innerHeight, props.max, props.bytes, reference]);

  const onMove = (event: React.MouseEvent<SVGRectElement>) => {
    if (!model) return;
    const bounds = event.currentTarget.getBoundingClientRect();
    const ratio = (event.clientX - bounds.left) / bounds.width;
    const target = model.start + ratio * (model.end - model.start);
    let low = 0;
    let high = points.length - 1;
    while (high - low > 1) {
      const mid = (low + high) >> 1;
      if (points[mid].t < target) low = mid;
      else high = mid;
    }
    setHover(target - points[low].t < points[high].t - target ? low : high);
  };

  const hovered = hover !== null && model ? points[Math.min(hover, points.length - 1)] : null;
  const tipLeft = hovered && model ? model.x(hovered.t) : 0;
  const flip = tipLeft > width * 0.6;

  return (
    <div>
      {series.length > 1 && (
        <div style={{ marginBottom: 8 }}>
          <Legend series={series} />
        </div>
      )}
      <div className="chart" ref={ref} style={{ height }}>
        {!model ? (
          <div className="chart-empty" style={{ height }}>
            {width > 0 && "Bu aralık için yeterli veri yok"}
          </div>
        ) : (
          <>
            <svg width={width} height={height} role="img">
              {model.yTicks.map((tick) => (
                <g key={tick}>
                  <line className="chart-grid" x1={MARGIN.left} x2={width - MARGIN.right} y1={model.y(tick)} y2={model.y(tick)} />
                  <text className="chart-axis" x={MARGIN.left - 8} y={model.y(tick) + 4} textAnchor="end">
                    {format(tick)}
                  </text>
                </g>
              ))}
              {model.xTicks.map((tick, index) => (
                <text
                  key={tick}
                  className="chart-axis"
                  x={model.x(tick)}
                  y={height - 5}
                  textAnchor={index === 0 ? "start" : index === model.xTicks.length - 1 ? "end" : "middle"}
                >
                  {model.span > DAY ? formatDayTime(tick) : model.span < 10 * MINUTE ? formatTimeSeconds(tick) : formatTime(tick)}
                </text>
              ))}
              {props.reference && (
                <g>
                  <line className="chart-reference" x1={MARGIN.left} x2={width - MARGIN.right} y1={model.y(props.reference.value)} y2={model.y(props.reference.value)} />
                  <text className="chart-axis chart-reference-label" x={width - MARGIN.right} y={model.y(props.reference.value) - 5} textAnchor="end">
                    {props.reference.label}
                  </text>
                </g>
              )}
              {(props.marks ?? [])
                .filter((mark) => mark.t >= model.start && mark.t <= model.end)
                .map((mark, index) => (
                  <g key={`${mark.t}-${mark.label}`}>
                    <line className="chart-mark" x1={model.x(mark.t)} x2={model.x(mark.t)} y1={MARGIN.top} y2={model.y(0)} />
                    <text
                      className="chart-axis"
                      x={model.x(mark.t) + (model.x(mark.t) > width * 0.7 ? -4 : 4)}
                      y={MARGIN.top + 10 + index * 14}
                      textAnchor={model.x(mark.t) > width * 0.7 ? "end" : "start"}
                    >
                      {mark.label}
                    </text>
                  </g>
                ))}
              {model.paths.map((path) => (
                <g key={path.key}>
                  {props.area && <path d={path.area} fill={path.color} opacity={0.1} />}
                  <path d={path.line} fill="none" stroke={path.color} strokeWidth={2} strokeLinejoin="round" strokeLinecap="round" />
                </g>
              ))}
              {hovered && (
                <g>
                  <line
                    className="chart-cursor"
                    x1={model.x(hovered.t)}
                    x2={model.x(hovered.t)}
                    y1={MARGIN.top}
                    y2={MARGIN.top + innerHeight}
                  />
                  {series.map((item) => {
                    const value = hovered[item.key];
                    if (value === null || value === undefined) return null;
                    return (
                      <circle
                        key={item.key}
                        cx={model.x(hovered.t)}
                        cy={model.y(value)}
                        r={4}
                        fill={item.color}
                        stroke="var(--surface)"
                        strokeWidth={2}
                      />
                    );
                  })}
                </g>
              )}
              <rect
                x={MARGIN.left}
                y={MARGIN.top}
                width={innerWidth}
                height={innerHeight}
                fill="transparent"
                onMouseMove={onMove}
                onMouseLeave={() => setHover(null)}
              />
            </svg>
            {hovered && (
              <div className="chart-tip" style={flip ? { right: width - tipLeft + 12 } : { left: tipLeft + 12 }}>
                <div className="chart-tip-time">
                  {model.span > DAY ? formatDayTime(hovered.t) : formatTimeSeconds(hovered.t)}
                </div>
                {series.map((item) => (
                  <div className="chart-tip-row" key={item.key}>
                    <span>
                      <i className="swatch" style={{ background: item.color }} />
                      {item.label}
                    </span>
                    <b>{hovered[item.key] === null || hovered[item.key] === undefined ? "-" : format(hovered[item.key] as number)}</b>
                  </div>
                ))}
              </div>
            )}
          </>
        )}
      </div>
    </div>
  );
}

export function BarChart(props: {
  bars: { t: number; value: number }[];
  label: string;
  height?: number;
  formatTick: (t: number) => string;
}) {
  const { bars, height = 200 } = props;
  const [ref, width] = useWidth();
  const [hover, setHover] = useState<number | null>(null);

  const innerWidth = Math.max(0, width - MARGIN.left - MARGIN.right);
  const innerHeight = height - MARGIN.top - MARGIN.bottom;
  const top = niceMax(Math.max(...bars.map((bar) => bar.value), 1));
  const slot = bars.length ? innerWidth / bars.length : 0;
  const barWidth = Math.max(2, Math.min(24, slot - 2));
  const y = (value: number) => MARGIN.top + innerHeight - (value / top) * innerHeight;
  const labelEvery = Math.max(1, Math.ceil(bars.length / Math.max(2, Math.floor(innerWidth / 70))));
  const hovered = hover !== null ? bars[hover] : null;
  const tipLeft = hover !== null ? MARGIN.left + slot * hover + slot / 2 : 0;

  return (
    <div className="chart" ref={ref} style={{ height }}>
      {width > 0 && (
        <svg width={width} height={height} role="img">
          {[0, 0.5, 1].map((ratio) => (
            <g key={ratio}>
              <line className="chart-grid" x1={MARGIN.left} x2={width - MARGIN.right} y1={y(top * ratio)} y2={y(top * ratio)} />
              <text className="chart-axis" x={MARGIN.left - 8} y={y(top * ratio) + 4} textAnchor="end">
                {formatNumber(top * ratio)}
              </text>
            </g>
          ))}
          {bars.map((bar, index) => {
            const x = MARGIN.left + slot * index + (slot - barWidth) / 2;
            const barHeight = bar.value > 0 ? Math.max(2, MARGIN.top + innerHeight - y(bar.value)) : 0;
            const radius = Math.min(4, barWidth / 2, barHeight);
            const base = MARGIN.top + innerHeight;
            return (
              <g key={bar.t}>
                {barHeight > 0 && (
                  <path
                    d={`M${x},${base}V${base - barHeight + radius}Q${x},${base - barHeight} ${x + radius},${base - barHeight}H${x + barWidth - radius}Q${x + barWidth},${base - barHeight} ${x + barWidth},${base - barHeight + radius}V${base}Z`}
                    fill="var(--series-1)"
                    opacity={hover === null || hover === index ? 1 : 0.55}
                  />
                )}
                {index % labelEvery === 0 && (
                  <text className="chart-axis" x={x + barWidth / 2} y={height - 5} textAnchor="middle">
                    {props.formatTick(bar.t)}
                  </text>
                )}
                <rect
                  x={MARGIN.left + slot * index}
                  y={MARGIN.top}
                  width={slot}
                  height={innerHeight}
                  fill="transparent"
                  onMouseEnter={() => setHover(index)}
                  onMouseLeave={() => setHover(null)}
                />
              </g>
            );
          })}
        </svg>
      )}
      {hovered && (
        <div className="chart-tip" style={tipLeft > width * 0.6 ? { right: width - tipLeft + 12 } : { left: tipLeft + 12 }}>
          <div className="chart-tip-time">{formatDayTime(hovered.t)}</div>
          <div className="chart-tip-row">
            <span>{props.label}</span>
            <b>{formatNumber(hovered.value)}</b>
          </div>
        </div>
      )}
    </div>
  );
}

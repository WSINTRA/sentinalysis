import { SegmentedControl } from "@mantine/core";
import type { Days, MetricRange } from "../api/types";

const DAYS_OPTIONS: Days[] = [1, 7, 30];

function dayLabel(days: Days): string {
  return days === 1 ? "24 h" : `${days} d`;
}

/** Window picker for the operational pages (24 h, 7 d, 30 d). */
export function DaysSelect({
  value,
  onChange,
  options = DAYS_OPTIONS,
}: {
  value: Days;
  onChange: (days: Days) => void;
  options?: Days[];
}) {
  return (
    <SegmentedControl
      size="xs"
      value={String(value)}
      onChange={(next) => onChange(Number(next) as Days)}
      data={options.map((days) => ({ label: dayLabel(days), value: String(days) }))}
    />
  );
}

const RANGE_LABELS: Record<MetricRange, string> = {
  "1h": "1 h",
  "6h": "6 h",
  "24h": "24 h",
  "7d": "7 d",
};

/** Window picker for the host metric charts. */
export function RangeSelect({
  value,
  onChange,
}: {
  value: MetricRange;
  onChange: (range: MetricRange) => void;
}) {
  return (
    <SegmentedControl
      size="xs"
      value={value}
      onChange={(next) => onChange(next as MetricRange)}
      data={(Object.keys(RANGE_LABELS) as MetricRange[]).map((range) => ({
        label: RANGE_LABELS[range],
        value: range,
      }))}
    />
  );
}

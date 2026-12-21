import { describe, expect, it } from "vitest";
import {
  formatAxisTime,
  formatBytes,
  formatMs,
  formatNumber,
  formatPercent,
  formatRate,
  formatTime,
  toGiB,
  toMiB,
} from "./format";

describe("format", () => {
  it("formats numbers and missing values", () => {
    expect(formatNumber(null)).toBe("–");
    expect(formatNumber(undefined)).toBe("–");
    expect(formatNumber(1234)).toBe((1234).toLocaleString());
    expect(formatNumber(1.234, 2)).toBe(
      (1.23).toLocaleString(undefined, { maximumFractionDigits: 2 }),
    );
  });

  it("formats bytes in binary units", () => {
    expect(formatBytes(512)).toBe("512 B");
    expect(formatBytes(1024)).toBe("1 KiB");
    expect(formatBytes(1536)).toBe("1.5 KiB");
    expect(formatBytes(5 * 1024 ** 3)).toBe("5 GiB");
    expect(formatBytes(null)).toBe("–");
  });

  it("formats rates, durations and percentages", () => {
    expect(formatRate(1024 ** 2 * 2.5)).toBe("2.5 MiB/s");
    expect(formatRate(null)).toBe("–");
    expect(formatMs(12.4)).toBe("12 ms");
    expect(formatMs(1500)).toBe("1.5 s");
    expect(formatMs(null)).toBe("–");
    expect(formatPercent(12.34)).toBe("12.3%");
    expect(formatPercent(null)).toBe("–");
  });

  it("formats UTC times and chart labels", () => {
    expect(formatTime("2026-12-21T10:32:45.000Z")).toBe("2026-12-21 10:32 UTC");
    expect(formatTime(null)).toBe("–");
    expect(formatTime("not a date")).toBe("not a date");
    expect(formatAxisTime("2026-12-21T10:32:45.000Z", false)).toBe("10:32");
    expect(formatAxisTime("2026-12-21T10:32:45.000Z", true)).toBe("12-21");
  });

  it("converts units for charts", () => {
    expect(toGiB(1024 ** 3)).toBe(1);
    expect(toMiB(1024 ** 2)).toBe(1);
  });
});

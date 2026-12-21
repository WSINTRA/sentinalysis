import { Paper, Title } from "@mantine/core";
import type { ReactNode } from "react";

/** A titled card wrapping a chart or table. */
export function ChartCard({ title, children }: { title: string; children: ReactNode }) {
  return (
    <Paper withBorder p="sm" radius="md">
      <Title order={5} size="h6" mb="xs">
        {title}
      </Title>
      {children}
    </Paper>
  );
}

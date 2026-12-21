import { Table, Text } from "@mantine/core";
import type { ReactNode } from "react";

export interface Column<T> {
  header: string;
  render: (row: T) => ReactNode;
  numeric?: boolean;
}

function defaultRowKey<T>(row: T, index: number): string {
  if (typeof row === "object" && row !== null && "id" in row) {
    return String((row as { id: unknown }).id);
  }
  return String(index);
}

/** A compact table with an empty state; numeric columns are right-aligned. */
export function DataTable<T>({
  rows,
  columns,
  rowKey = defaultRowKey,
  empty = "No data in this window.",
}: {
  rows: T[];
  columns: Column<T>[];
  rowKey?: (row: T, index: number) => string;
  empty?: string;
}) {
  if (rows.length === 0) {
    return (
      <Text c="dimmed" size="sm">
        {empty}
      </Text>
    );
  }
  return (
    <Table.ScrollContainer minWidth={480}>
      <Table
        highlightOnHover
        verticalSpacing="xs"
        fz="sm"
        style={{ fontVariantNumeric: "tabular-nums" }}
      >
        <Table.Thead>
          <Table.Tr>
            {columns.map((column) => (
              <Table.Th key={column.header} ta={column.numeric ? "right" : undefined}>
                {column.header}
              </Table.Th>
            ))}
          </Table.Tr>
        </Table.Thead>
        <Table.Tbody>
          {rows.map((row, index) => (
            <Table.Tr key={rowKey(row, index)}>
              {columns.map((column) => (
                <Table.Td key={column.header} ta={column.numeric ? "right" : undefined}>
                  {column.render(row)}
                </Table.Td>
              ))}
            </Table.Tr>
          ))}
        </Table.Tbody>
      </Table>
    </Table.ScrollContainer>
  );
}

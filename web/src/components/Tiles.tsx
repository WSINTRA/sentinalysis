import { Paper, SimpleGrid, Text } from "@mantine/core";

export interface Tile {
  label: string;
  value: string;
}

/** A row of headline numbers. */
export function StatTiles({ items }: { items: Tile[] }) {
  return (
    <SimpleGrid cols={{ base: 2, sm: 3, lg: 5 }} spacing="sm">
      {items.map((tile) => (
        <Paper key={tile.label} withBorder p="sm" radius="md">
          <Text size="xl" fw={600} ff="monospace" style={{ fontVariantNumeric: "tabular-nums" }}>
            {tile.value}
          </Text>
          <Text size="xs" c="dimmed">
            {tile.label}
          </Text>
        </Paper>
      ))}
    </SimpleGrid>
  );
}

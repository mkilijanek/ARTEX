"use client";

import { DownloadIcon } from "lucide-react";

import { Button } from "@/components/ui/button";
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuTrigger,
} from "@/components/ui/dropdown-menu";
import { Spinner } from "@/components/ui/spinner";

export type ExportMenuItem = { label: string; onSelect: () => void };

// Small "Export" dropdown shared by the coverage graph and the assets views.
export function ExportMenu({
  items,
  disabled,
  busy,
  busyLabel,
  className,
}: {
  items: ExportMenuItem[];
  disabled?: boolean;
  busy?: boolean;
  busyLabel?: string;
  className?: string;
}) {
  return (
    <DropdownMenu>
      <DropdownMenuTrigger asChild>
        {/* biome-ignore lint/nursery/useNullishCoalescing: boolean or; ?? would ignore busy when disabled is false */}
        <Button variant="outline" size="sm" className={className} disabled={disabled || busy}>
          {busy ? <Spinner data-icon="inline-start" /> : <DownloadIcon data-icon="inline-start" />}
          {busy ? (busyLabel ?? "Exporting…") : "Export"}
        </Button>
      </DropdownMenuTrigger>
      <DropdownMenuContent align="end">
        {items.map((item) => (
          <DropdownMenuItem key={item.label} onSelect={item.onSelect}>
            {item.label}
          </DropdownMenuItem>
        ))}
      </DropdownMenuContent>
    </DropdownMenu>
  );
}

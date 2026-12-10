"use client";

import { Badge } from "@/components/ui/badge";
import type { ChatBridgeStatus } from "@/lib/types";

export function StatusBadge({ status }: { status: ChatBridgeStatus }) {
  switch (status.state) {
    case "online":
      return <Badge>Online</Badge>;
    case "connecting":
      return <Badge variant="secondary">Connecting</Badge>;
    case "error":
      return <Badge variant="destructive">Error</Badge>;
    default:
      return <Badge variant="outline">Off</Badge>;
  }
}

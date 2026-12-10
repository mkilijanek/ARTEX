"use client";

import * as React from "react";

import { toast } from "sonner";

import { Button } from "@/components/ui/button";
import { api } from "@/lib/api";
import { CHAT_TRANSPORTS, type ChatTransportKind, initialTransport } from "@/lib/chat-bridge";
import type { ChatBridge } from "@/lib/types";

import { StatusBadge } from "./_components/shared";
import { SignalCard } from "./_components/signal-card";
import { TelegramCard } from "./_components/telegram-card";

// How often the live status ("bot online") is refreshed while the page is open.
const STATUS_POLL_MS = 5000;

export default function ChatBridgePage() {
  const [bridges, setBridges] = React.useState<ChatBridge[]>([]);
  const [loaded, setLoaded] = React.useState(false);
  // Which chat app the page shows. It is a view only: choosing saves nothing and changes nothing on the
  // server. Each app keeps its own saved configuration and its own Enabled switch.
  const [kind, setKind] = React.useState<ChatTransportKind>("telegram");
  const picked = React.useRef(false);

  const load = React.useCallback(async () => {
    const list = await api.chatBridges();
    setBridges(list);
    if (!picked.current) {
      picked.current = true;
      setKind(initialTransport(list));
    }
    setLoaded(true);
  }, []);

  React.useEffect(() => {
    load().catch((e) => toast.error(`Failed to load the chat bot settings: ${(e as Error).message}`));
    // Only the status is refreshed; each card keeps what the operator is typing.
    const id = window.setInterval(() => {
      load().catch(() => {
        // A missed refresh is retried on the next tick; the status card keeps its last value.
      });
    }, STATUS_POLL_MS);
    return () => window.clearInterval(id);
  }, [load]);

  const byKind = (k: string) => bridges.find((b) => b.kind === k);
  const onSaved = (saved: ChatBridge) => setBridges((list) => [...list.filter((b) => b.kind !== saved.kind), saved]);

  return (
    <div className="flex flex-1 flex-col gap-4 md:gap-6">
      <div>
        <h1 className="font-semibold text-xl tracking-tight">Chat bot</h1>
        <p className="text-muted-foreground text-sm">
          {
            "Talk to ARTEX from Telegram or Signal. Only the chats you allow can use the bot; Telegram refuses every other chat once and then ignores it, Signal does not answer unknown senders at all."
          }
        </p>
      </div>

      <div className="grid gap-2">
        <fieldset className="m-0 flex min-w-0 flex-wrap items-center gap-2 border-0 p-0" aria-label="Chat app">
          {CHAT_TRANSPORTS.map((t) => {
            const b = byKind(t.kind);
            return (
              <Button
                key={t.kind}
                variant={kind === t.kind ? "default" : "outline"}
                aria-pressed={kind === t.kind}
                onClick={() => setKind(t.kind)}
              >
                {t.label}
                {b?.enabled && <StatusBadge status={b.status} />}
              </Button>
            );
          })}
        </fieldset>
        <p className="text-muted-foreground text-xs">
          {
            "Choosing a chat app only shows its settings. Each one is switched on by its own Enabled switch and keeps its own configuration, so switching the view never changes or loses the other one. Both can be on at the same time."
          }
        </p>
      </div>

      {kind === "telegram" ? (
        <TelegramCard bridge={byKind("telegram")} loaded={loaded} onSaved={onSaved} />
      ) : (
        <SignalCard bridge={byKind("signal")} loaded={loaded} onSaved={onSaved} />
      )}
    </div>
  );
}

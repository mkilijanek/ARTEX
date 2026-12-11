"use client";

import * as React from "react";

import Link from "next/link";

import { PlugZapIcon, PlusIcon, SaveIcon } from "lucide-react";
import { toast } from "sonner";

import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Label } from "@/components/ui/label";
import { Switch } from "@/components/ui/switch";
import { Textarea } from "@/components/ui/textarea";
import { api } from "@/lib/api";
import { addAllowedID, invalidSignalIDs, parseIDs, pruneApprovalChats, shortUUID } from "@/lib/chat-bridge";
import type { ChatBridge, ChatBridgeStatus, SignalAccountStatus } from "@/lib/types";

import { ApprovalSettings } from "./approvals";
import { StatusBadge } from "./shared";

const KIND = "signal";
const ACCOUNT_POLL_MS = 10000;

interface Form {
  enabled: boolean;
  chats: string; // one account UUID per line
  refuseReply: boolean; // answer a stranger with its UUID instead of staying silent
  approvalChats: string[];
  approvalExcerpt: boolean;
  shareText: boolean;
}

function formFrom(b: ChatBridge | undefined): Form {
  return {
    enabled: b?.enabled ?? false,
    chats: (b?.allowed_chats ?? []).join("\n"),
    refuseReply: b?.config.refuse_reply === true,
    approvalChats: b?.approval_chats ?? [],
    approvalExcerpt: b?.approval_excerpt ?? false,
    shareText: b?.share_text ?? false,
  };
}

// accountLine says in one sentence what the sidecar's account is, from the Signal account card's own status.
function accountLine(s: SignalAccountStatus | null, err: string | null): { text: string; ok: boolean } {
  if (err) return { text: err, ok: false };
  if (!s) return { text: "Loading the account…", ok: false };
  if (s.mode === "off") return { text: "The Signal service is not configured on this server.", ok: false };
  if (!s.sidecar.alive) return { text: "The Signal service is not connected.", ok: false };
  if (s.state !== "linked") return { text: "No Signal account is linked.", ok: false };
  if (!s.account.confirmed) return { text: `Account ${s.account.number_hint} is linked but not confirmed.`, ok: false };
  return { text: `Account ${s.account.number_hint} (linked and confirmed).`, ok: true };
}

export function SignalCard({
  bridge,
  loaded,
  onSaved,
}: {
  bridge: ChatBridge | undefined;
  loaded: boolean;
  onSaved: (b: ChatBridge) => void;
}) {
  const [form, setForm] = React.useState<Form>(formFrom(undefined));
  const [saving, setSaving] = React.useState(false);
  const [testing, setTesting] = React.useState(false);
  const [account, setAccount] = React.useState<SignalAccountStatus | null>(null);
  const [accountErr, setAccountErr] = React.useState<string | null>(null);
  const filled = React.useRef(false);

  React.useEffect(() => {
    if (loaded && !filled.current) {
      filled.current = true;
      setForm(formFrom(bridge));
    }
  }, [loaded, bridge]);

  // The account is the one linked under System → Notifications; this card only shows it.
  React.useEffect(() => {
    let alive = true;
    const load = () =>
      api
        .signalAccount()
        .then((s) => {
          if (!alive) return;
          setAccount(s);
          setAccountErr(null);
        })
        .catch((e) => {
          if (alive) setAccountErr(`Could not load the Signal account: ${(e as Error).message}`);
        });
    void load();
    const id = window.setInterval(load, ACCOUNT_POLL_MS);
    return () => {
      alive = false;
      window.clearInterval(id);
    };
  }, []);

  const invalid = invalidSignalIDs(form.chats);

  async function save() {
    if (invalid.length > 0) {
      toast.error("Allowed senders must be Signal account UUIDs, not phone numbers.");
      return;
    }
    setSaving(true);
    try {
      const saved = await api.chatBridgeSave(KIND, {
        enabled: form.enabled,
        config: { refuse_reply: form.refuseReply },
        allowed_chats: parseIDs(form.chats),
        share_text: form.shareText,
        approval_chats: pruneApprovalChats(KIND, form.approvalChats, form.chats),
        approval_excerpt: form.approvalExcerpt,
      });
      onSaved(saved);
      setForm(formFrom(saved));
      toast.success("Saved");
    } catch (e) {
      toast.error(`Save failed: ${(e as Error).message}`);
    } finally {
      setSaving(false);
    }
  }

  async function test() {
    setTesting(true);
    try {
      const r = await api.chatBridgeTest(KIND);
      toast.success(`Signal service reachable, account ${r.bot.id}, ${r.latency_ms} ms`);
    } catch (e) {
      toast.error(`Connection test failed: ${(e as Error).message}`);
    } finally {
      setTesting(false);
    }
  }

  const status: ChatBridgeStatus = bridge?.status ?? { state: "off" };
  const acct = accountLine(account, accountErr);
  const allowed = parseIDs(form.chats);
  const unknown = (bridge?.unknown_senders ?? []).filter((u) => !allowed.includes(u.id));

  return (
    <>
      <Card className="gap-3">
        <CardHeader>
          <CardTitle className="flex items-center gap-2 text-base">
            {"Status"}
            <StatusBadge status={status} />
          </CardTitle>
        </CardHeader>
        <CardContent className="grid gap-1 text-sm">
          <p className={acct.ok ? "" : "text-amber-600 dark:text-amber-400"}>
            {"Signal account"}: {acct.text}{" "}
            <Link href="/system/notify" className="underline">
              {"Link or change it under Notifications"}
            </Link>
          </p>
          {status.state === "off" && (
            <p className="text-muted-foreground">The bot is off. Allow a sender and switch it on.</p>
          )}
          {status.last_poll_at && (
            <p className="text-muted-foreground">Last poll: {new Date(status.last_poll_at).toLocaleString()}</p>
          )}
          {status.state === "error" && status.last_error && (
            <p className="break-words text-destructive">{status.last_error}</p>
          )}
        </CardContent>
      </Card>

      <Card className="gap-3">
        <CardHeader>
          <CardTitle className="text-base">Signal</CardTitle>
        </CardHeader>
        <CardContent className="grid gap-5">
          <p className="rounded-md border border-amber-500/40 bg-amber-500/10 p-3 text-xs">
            {
              "Receiving Signal messages has not been verified against a live account yet: the message format is taken from the signal-cli manual. Check it with your own number before you rely on it (docs/chat-bridge.md, “Check Signal with your own number”). Use a dedicated Signal number for the bot, not your personal one."
            }
          </p>

          <div className="flex items-center gap-3">
            <Switch
              id="cb-sig-enabled"
              checked={form.enabled}
              disabled={!loaded}
              onCheckedChange={(v) => setForm((f) => ({ ...f, enabled: v }))}
            />
            <Label htmlFor="cb-sig-enabled">Enabled</Label>
          </div>

          <div className="grid gap-2">
            <Label htmlFor="cb-sig-chats">Allowed senders (account UUIDs)</Label>
            <Textarea
              id="cb-sig-chats"
              rows={4}
              className="font-mono"
              placeholder={"123e4567-e89b-42d3-a456-426614174000"}
              value={form.chats}
              onChange={(e) => setForm((f) => ({ ...f, chats: e.target.value }))}
            />
            <p className="text-muted-foreground text-xs">
              {
                "One per line, lower case. Only direct chats are served; groups are not supported yet. A phone number is not accepted, because numbers can be reassigned. Message the bot's number from your phone, and your UUID appears under “Unknown senders” below."
              }
            </p>
            {invalid.length > 0 && (
              <p className="text-destructive text-xs">{`Not an account UUID: ${invalid.join(", ")}`}</p>
            )}
            {form.enabled && allowed.length === 0 && (
              <p className="text-amber-600 text-xs dark:text-amber-400">
                {
                  "No sender is allowed yet: the bot serves nobody and answers nobody. That is the safe default. Add a sender to start using it."
                }
              </p>
            )}
          </div>

          <div className="grid gap-2">
            <Label>Unknown senders</Label>
            {unknown.length === 0 ? (
              <p className="text-muted-foreground text-xs">
                {
                  "None since the bot started. A sender who is not allowed gets no reply; it is listed here (in memory only) so you can allow it."
                }
              </p>
            ) : (
              <ul className="grid gap-1 text-sm">
                {unknown.map((u) => (
                  <li key={u.id} className="flex flex-wrap items-center gap-2">
                    <span className="font-mono" title={u.id}>
                      {shortUUID(u.id)}
                    </span>
                    {u.name && <span className="text-muted-foreground">{`“${u.name}” (their own claim)`}</span>}
                    <span className="text-muted-foreground text-xs">
                      {`${u.count} message${u.count === 1 ? "" : "s"}, last ${new Date(u.last_seen).toLocaleString()}`}
                    </span>
                    <Button
                      size="sm"
                      variant="outline"
                      onClick={() => setForm((f) => ({ ...f, chats: addAllowedID(f.chats, u.id) }))}
                    >
                      <PlusIcon />
                      Add
                    </Button>
                  </li>
                ))}
              </ul>
            )}
            <p className="text-muted-foreground text-xs">
              {"Add only a sender you recognise, then Save. A display name is chosen by the sender and proves nothing."}
            </p>
          </div>

          <div className="grid gap-2">
            <div className="flex items-center gap-3">
              <Switch
                id="cb-sig-refuse"
                checked={form.refuseReply}
                disabled={!loaded}
                onCheckedChange={(v) => setForm((f) => ({ ...f, refuseReply: v }))}
              />
              <Label htmlFor="cb-sig-refuse">Answer unknown senders with their UUID</Label>
            </div>
            <p className="text-muted-foreground text-xs">
              {
                "Off (recommended): strangers get no reply at all. On: each unknown sender gets one reply naming its UUID, which tells anyone who finds the number that a bot lives there."
              }
            </p>
          </div>

          <ApprovalSettings
            kind="signal"
            bridge={bridge}
            chatsText={form.chats}
            approvalChats={form.approvalChats}
            excerpt={form.approvalExcerpt}
            disabled={!loaded}
            onChats={(next) => setForm((f) => ({ ...f, approvalChats: next }))}
            onExcerpt={(on) => setForm((f) => ({ ...f, approvalExcerpt: on }))}
          />

          <div className="grid gap-2">
            <div className="flex items-center gap-3">
              <Switch
                id="cb-sig-share"
                checked={form.shareText}
                disabled={!loaded}
                onCheckedChange={(v) => setForm((f) => ({ ...f, shareText: v }))}
              />
              <Label htmlFor="cb-sig-share">Send text excerpts</Label>
            </div>
            <p className="text-muted-foreground text-xs">
              {
                "Off: answers of the main agent are announced with a link. On: the bot also sends filtered excerpts. Replies are cut to 2000 bytes."
              }
            </p>
          </div>

          <div className="flex flex-wrap gap-2">
            <Button onClick={save} disabled={!loaded || saving}>
              <SaveIcon />
              {saving ? "Saving…" : "Save"}
            </Button>
            <Button variant="outline" onClick={test} disabled={!bridge?.configured || testing}>
              <PlugZapIcon />
              {testing ? "Testing…" : "Test connection"}
            </Button>
          </div>
          <p className="text-muted-foreground text-xs">
            {
              "Signal has no buttons, so approvals are typed (/allow <id> <code>, /deny <id>). Commands: /tasks, /task <id>, /pause, /resume, /findings. Any other message goes to the main agent of the chat's selected task. A sender is limited to 20 messages a minute, and messages over 4096 bytes are not delivered."
            }
          </p>
        </CardContent>
      </Card>
    </>
  );
}

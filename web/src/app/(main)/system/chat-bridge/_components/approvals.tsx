"use client";

import { Label } from "@/components/ui/label";
import { Switch } from "@/components/ui/switch";
import {
  type ChatTransportKind,
  canApproveFrom,
  parseIDs,
  shortUUID,
  toggleApprovalChat,
} from "@/lib/chat-bridge";
import type { ChatBridge } from "@/lib/types";

// Remote approvals (ADR 0017, S6): which allowed direct chats receive a pending approval and may decide it, and whether
// the message carries an excerpt of the tool input. Both are saved with the card's Save button. Off by default.
export function ApprovalSettings({
  kind,
  bridge,
  chatsText,
  approvalChats,
  excerpt,
  disabled,
  onChats,
  onExcerpt,
}: {
  kind: ChatTransportKind;
  bridge: ChatBridge | undefined;
  chatsText: string;
  approvalChats: string[];
  excerpt: boolean;
  disabled: boolean;
  onChats: (next: string[]) => void;
  onExcerpt: (on: boolean) => void;
}) {
  const allowed = parseIDs(chatsText);
  const buttons = (bridge?.approval_mode ?? (kind === "telegram" ? "buttons" : "code")) === "buttons";
  const notes = bridge?.approval_notes ?? [];
  return (
    <div className="grid gap-3 rounded-md border p-3">
      <Label>Remote approvals</Label>
      <p className="text-muted-foreground text-xs">
        {buttons
          ? "A pending approval of a tool call is sent to the chats ticked below with Allow and Block buttons. The Allow button carries a one-time code that is valid for 10 minutes or the approval's own timeout, whichever is shorter. Whoever decides first wins; the web page and the timeout still work, and a request nobody decides ends as it always did."
          : "A pending approval of a tool call is sent to the chats ticked below with a one-time code. Reply /allow <id> <code> to allow it or /deny <id> to block it. The code is valid for 10 minutes or the approval's own timeout, whichever is shorter, for 3 wrong tries, and once. Whoever decides first wins; the web page and the timeout still work, and a request nobody decides ends as it always did."}
      </p>
      {allowed.length === 0 ? (
        <p className="text-muted-foreground text-xs">Allow a chat first, save, then tick it here.</p>
      ) : (
        <ul className="grid gap-2">
          {allowed.map((id) => {
            const ok = canApproveFrom(kind, id);
            const domId = `cb-${kind}-approve-${id}`;
            return (
              <li key={id} className="flex items-center gap-3">
                <Switch
                  id={domId}
                  checked={ok && approvalChats.includes(id)}
                  disabled={disabled || !ok}
                  onCheckedChange={(v) => onChats(toggleApprovalChat(approvalChats, id, v))}
                />
                <Label htmlFor={domId} className="font-mono text-sm">
                  {kind === "signal" ? shortUUID(id) : id}
                </Label>
                {!ok && <span className="text-muted-foreground text-xs">groups cannot approve</span>}
              </li>
            );
          })}
        </ul>
      )}
      <div className="grid gap-2">
        <div className="flex items-center gap-3">
          <Switch
            id={`cb-${kind}-excerpt`}
            checked={excerpt}
            disabled={disabled}
            onCheckedChange={onExcerpt}
          />
          <Label htmlFor={`cb-${kind}-excerpt`}>Include an excerpt of the tool input</Label>
        </div>
        <p className="text-muted-foreground text-xs">
          {
            "Off (recommended): the message says which tool and rule asked, with a link, and nothing from the call. On: it also shows up to 200 characters of the tool input, filtered for secrets and code. That text is written by the model and can be worded to persuade you; never approve because of it."
          }
        </p>
      </div>
      {kind === "signal" && (
        <p className="text-muted-foreground text-xs">
          {
            "Signal: an approval is sent to, and accepted from, a chat only while its safety number is trusted. If the sender's key changed, verify the safety number on the phone, then decide in ARTEX. The code does not protect against a stolen phone or account: leave approvals off if the phone is not trusted that far."
          }
        </p>
      )}
      {notes.length > 0 && (
        <ul className="grid gap-1 text-xs text-amber-600 dark:text-amber-400">
          {notes.map((n) => (
            <li key={`${n.at}-${n.chat}-${n.reason}`}>
              {`${new Date(n.at).toLocaleString()} ${n.chat}: ${n.reason}`}
            </li>
          ))}
        </ul>
      )}
    </div>
  );
}

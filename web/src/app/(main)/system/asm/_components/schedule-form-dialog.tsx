"use client";

import * as React from "react";

import { toast } from "sonner";

import { Alert, AlertDescription, AlertTitle } from "@/components/ui/alert";
import { Button } from "@/components/ui/button";
import { Checkbox } from "@/components/ui/checkbox";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import { Input } from "@/components/ui/input";
import { Textarea } from "@/components/ui/textarea";
import { api } from "@/lib/api";
import {
  ASM_LIMIT_CEILINGS,
  type ASMForm,
  type ASMSchedule,
  emptyForm,
  formFromSchedule,
  formToPayload,
  validateForm,
} from "@/lib/asm";

import { errMsg, Field } from "./asm-bits";

// Server-side validation answers 400 with {error, problems[]}; http() keeps only error, so the form shows that text.
export function ScheduleFormDialog({
  open,
  schedule,
  onClose,
  onSaved,
}: {
  open: boolean;
  schedule: ASMSchedule | null;
  onClose: () => void;
  onSaved: (s: ASMSchedule) => void;
}) {
  const [f, setF] = React.useState<ASMForm>(emptyForm);
  const [problems, setProblems] = React.useState<string[]>([]);
  const [saving, setSaving] = React.useState(false);

  React.useEffect(() => {
    if (!open) return;
    setF(schedule ? formFromSchedule(schedule) : emptyForm());
    setProblems([]);
  }, [open, schedule]);

  const set = <K extends keyof ASMForm>(k: K, v: ASMForm[K]) => setF((cur) => ({ ...cur, [k]: v }));
  const text = (k: keyof ASMForm) => ({
    value: f[k] as string,
    onChange: (e: React.ChangeEvent<HTMLInputElement | HTMLTextAreaElement>) => set(k, e.target.value as never),
  });

  // The default prompt is the one of the seeded "asm" agent (System > Agent), editable there. The API has no read of the
  // pristine built-in text, so this loads the agent's current prompt as the starting point for a schedule's own copy.
  const loadTemplate = async () => {
    try {
      const d = await api.getAgent("asm");
      if (!d.prompt) throw new Error("the asm agent has no prompt");
      set("prompt", d.prompt);
    } catch (e) {
      toast.error(`The template cannot be loaded: ${errMsg(e)}`);
    }
  };

  const save = async () => {
    const local = validateForm(f);
    setProblems(local);
    if (local.length > 0) return;
    setSaving(true);
    try {
      // The enabled flag is never part of this form: it has its own switch, so a save cannot enable a schedule.
      const body = formToPayload(f);
      const saved = schedule ? await api.asmUpdateSchedule(schedule.id, body) : await api.asmCreateSchedule(body);
      toast.success(schedule ? "Schedule saved" : "Schedule created (disabled)");
      onSaved(saved);
      onClose();
    } catch (e) {
      setProblems([errMsg(e)]);
    } finally {
      setSaving(false);
    }
  };

  const C = ASM_LIMIT_CEILINGS;
  return (
    <Dialog open={open} onOpenChange={(o) => !o && !saving && onClose()}>
      <DialogContent className="max-h-[90vh] overflow-y-auto sm:max-w-3xl">
        <DialogHeader>
          <DialogTitle>{schedule ? `Edit schedule: ${schedule.name}` : "New ASM schedule"}</DialogTitle>
          <DialogDescription>
            External attack surface management, passive and low-impact checks only. A schedule is created disabled. No
            run starts without a RoE id, an approver and a valid-until date in the future.
          </DialogDescription>
        </DialogHeader>

        {problems.length > 0 && (
          <Alert variant="destructive">
            <AlertTitle>The schedule cannot be saved</AlertTitle>
            <AlertDescription>
              <ul className="list-disc pl-4">
                {problems.map((p) => (
                  <li key={p}>{p}</li>
                ))}
              </ul>
            </AlertDescription>
          </Alert>
        )}

        <section className="space-y-3">
          <h3 className="text-sm font-semibold">Schedule</h3>
          <div className="grid gap-3 sm:grid-cols-2">
            <Field id="asm-name" label="Name">
              <Input id="asm-name" {...text("name")} />
            </Field>
            <Field id="asm-cron" label="Cron" hint="5 fields: minute hour day-of-month month day-of-week.">
              <Input id="asm-cron" className="font-mono" {...text("cron")} />
            </Field>
            <Field id="asm-tz" label="Timezone" hint="IANA name, for example Europe/Warsaw.">
              <Input id="asm-tz" {...text("timezone")} />
            </Field>
            <div className="grid grid-cols-2 gap-3">
              <Field id="asm-ws" label="Window start" hint="HH:MM, may cross midnight.">
                <Input id="asm-ws" className="font-mono" {...text("windowStart")} />
              </Field>
              <Field id="asm-we" label="Window end" hint="Hard deadline of a run.">
                <Input id="asm-we" className="font-mono" {...text("windowEnd")} />
              </Field>
            </div>
          </div>
        </section>

        <section className="space-y-3">
          <h3 className="text-sm font-semibold">Scope (scope.yaml)</h3>
          <Textarea id="asm-scope" rows={10} className="font-mono text-xs" spellCheck={false} {...text("scope")} />
          <p className="text-muted-foreground text-xs">
            Keys: seed_domains, seed_ips (addresses in owned_cidrs that no name points at), owned_cidrs, owned_asns,
            exclusions (domains, cidrs, ips), custom_ports, sensitive_paths, api_doc_paths (up to 8 absolute API
            description paths; omitted means the default list, [] disables). Exclusions win. Passive discovery only: no
            wordlist. The server validates the scope on save.
          </p>
          <div className="flex items-center gap-2 text-sm">
            <Checkbox
              id="asm-private"
              checked={f.scopeAllowPrivate}
              onCheckedChange={(v) => set("scopeAllowPrivate", v === true)}
            />
            <label htmlFor="asm-private">Allow private address ranges in the scope</label>
          </div>
        </section>

        <section className="space-y-3">
          <h3 className="text-sm font-semibold">Limits</h3>
          <div className="grid gap-3 sm:grid-cols-3">
            <Field id="asm-rps" label="Requests/s per host" hint={`Up to ${C.rps_per_host}.`}>
              <Input id="asm-rps" inputMode="decimal" {...text("rpsPerHost")} />
            </Field>
            <Field id="asm-rpsg" label="Requests/s, global" hint={`Up to ${C.rps_global}.`}>
              <Input id="asm-rpsg" inputMode="decimal" {...text("rpsGlobal")} />
            </Field>
            <Field id="asm-conns" label="Connections per host" hint={`Up to ${C.max_conns_per_host}.`}>
              <Input id="asm-conns" inputMode="numeric" {...text("maxConnsPerHost")} />
            </Field>
            <Field id="asm-ports" label="Top ports" hint={`Up to ${C.top_ports}.`}>
              <Input id="asm-ports" inputMode="numeric" {...text("topPorts")} />
            </Field>
            <Field id="asm-calls" label="Tool calls per run" hint={`Up to ${C.run_max_tool_calls}.`}>
              <Input id="asm-calls" inputMode="numeric" {...text("runMaxToolCalls")} />
            </Field>
            <Field id="asm-tokens" label="Tokens per run" hint={`Up to ${C.run_max_tokens}.`}>
              <Input id="asm-tokens" inputMode="numeric" {...text("runMaxTokens")} />
            </Field>
          </div>
          <Field
            id="asm-ua"
            label="User agent"
            hint="Sent on every active request. It must contain a contact (an e-mail or a URL)."
          >
            <Input id="asm-ua" {...text("userAgent")} />
          </Field>
          <h4 className="text-xs font-semibold uppercase tracking-wide text-muted-foreground">
            Stop conditions (per host)
          </h4>
          <div className="grid gap-3 sm:grid-cols-4">
            <Field id="asm-s5" label="Consecutive 5xx" hint={`1 to ${C.consecutive_5xx}.`}>
              <Input id="asm-s5" inputMode="numeric" {...text("stop5xx")} />
            </Field>
            <Field
              id="asm-sl"
              label="Latency factor"
              hint={`${C.latency_factor_min} to ${C.latency_factor_max} times the median.`}
            >
              <Input id="asm-sl" inputMode="decimal" {...text("stopLatencyFactor")} />
            </Field>
            <Field id="asm-sw" label="WAF statuses" hint="Comma separated.">
              <Input id="asm-sw" {...text("stopWafStatuses")} />
            </Field>
            <Field id="asm-sc" label="WAF block count" hint={`1 to ${C.waf_block_count}.`}>
              <Input id="asm-sc" inputMode="numeric" {...text("stopWafCount")} />
            </Field>
          </div>
        </section>

        <section className="space-y-3">
          <h3 className="text-sm font-semibold">Authorisation (rules of engagement)</h3>
          <div className="grid gap-3 sm:grid-cols-3">
            <Field id="asm-roe" label="RoE id">
              <Input id="asm-roe" {...text("roeId")} />
            </Field>
            <Field id="asm-appr" label="Approver">
              <Input id="asm-appr" {...text("roeApprover")} />
            </Field>
            <Field id="asm-until" label="Valid until" hint="Last day a run may start (UTC).">
              <Input id="asm-until" type="date" {...text("roeValidUntil")} />
            </Field>
          </div>
        </section>

        <section className="space-y-3">
          <h3 className="text-sm font-semibold">Agent prompt and report</h3>
          <Field
            id="asm-prompt"
            label="Prompt"
            hint="Empty uses the built-in default prompt. The tool policy and the scope are enforced in code whatever the prompt says."
          >
            <Textarea id="asm-prompt" rows={8} className="font-mono text-xs" spellCheck={false} {...text("prompt")} />
          </Field>
          <div className="flex justify-end">
            <Button
              type="button"
              variant="outline"
              size="sm"
              disabled={f.prompt === ""}
              onClick={() => set("prompt", "")}
            >
              Reset to default
            </Button>
          </div>
          <Field
            id="asm-lang"
            label="Summary language"
            hint="A language tag, for example en or pl."
            className="sm:w-1/3"
          >
            <Input id="asm-lang" {...text("summaryLanguage")} />
          </Field>
        </section>

        <section className="space-y-3">
          <h3 className="text-sm font-semibold">Retention</h3>
          <div className="grid gap-3 sm:grid-cols-2">
            <Field
              id="asm-keep"
              label="Runs whose artifacts are kept"
              hint="Default 10. The newest complete run is kept as the baseline."
            >
              <Input id="asm-keep" inputMode="numeric" {...text("retentionRuns")} />
            </Field>
            <Field
              id="asm-logs"
              label="Runs whose actions.log is kept"
              hint="Default 3. Cannot exceed the number of runs kept."
            >
              <Input id="asm-logs" inputMode="numeric" {...text("actionsLogRuns")} />
            </Field>
          </div>
        </section>

        <DialogFooter>
          <Button variant="outline" onClick={onClose} disabled={saving}>
            Cancel
          </Button>
          <Button onClick={save} disabled={saving}>
            {saving ? "Saving..." : "Save"}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}

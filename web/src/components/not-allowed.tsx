"use client";

import Link from "next/link";

import { ShieldOff } from "lucide-react";

import { Button } from "@/components/ui/button";

// NotAllowed is shown for a page that needs the administrator role (direct URL navigation to /system) and for a 403
// forbidden_role. The server is the control; this only explains the refusal.
export function NotAllowed({ what }: { readonly what?: string }) {
  return (
    <div role="alert" className="mx-auto flex max-w-md flex-col items-center gap-3 py-24 text-center">
      <div className="flex size-12 items-center justify-center rounded-full bg-muted text-muted-foreground">
        <ShieldOff className="size-6" />
      </div>
      <h2 className="font-semibold text-lg">Not allowed</h2>
      <p className="text-muted-foreground text-sm">
        {what ?? "This page"} needs the administrator role. Your account is an analyst account; ask the administrator if
        you need a change.
      </p>
      <Button asChild variant="outline">
        <Link prefetch={false} href="/function/tasks">
          Go to Tasks
        </Link>
      </Button>
    </div>
  );
}

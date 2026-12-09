"use client";

import { type ReactNode, useCallback, useEffect, useRef, useState } from "react";

import { usePathname } from "next/navigation";

import { toast } from "sonner";

import { IsolationBanner } from "@/components/isolation-banner";
import { NotAllowed } from "@/components/not-allowed";
import { Separator } from "@/components/ui/separator";
import { SidebarTrigger } from "@/components/ui/sidebar";
import { useCurrentUser } from "@/hooks/use-current-user";
import { api } from "@/lib/api";
import { canViewPath } from "@/lib/access";
import {
  displayedIsolation,
  ISOLATION_POLL_MS,
  type IsolationState,
  isolationBannerKind,
  nextIsolationState,
} from "@/lib/isolation-banner";
import { cn } from "@/lib/utils";

import { AccountSwitcher } from "./sidebar/account-switcher";
import { ChangePasswordDialog } from "./sidebar/change-password-dialog";
import { LayoutControls } from "./sidebar/layout-controls";
import { SearchDialog } from "./sidebar/search-dialog";
import { ThemeSwitcher } from "./sidebar/theme-switcher";

// Task detail pages stay as-is: they bring their own header/Tabs and padding, so no extra global header or padding is stacked here.
function isFullBleed(pathname: string) {
  const p = (() => {
    try {
      return decodeURIComponent(pathname);
    } catch {
      return pathname;
    }
  })();
  // Static export enables trailingSlash, so the list page's own pathname is "/function/tasks/",
  // strip the trailing slash before the prefix test, or the list page would be mistaken for a detail page and lose the global header.
  const normalized = p.replace(/\/+$/, "");
  return normalized.startsWith("/function/tasks/");
}

export function MainContent({ children }: { children: ReactNode }) {
  const currentUser = useCurrentUser();
  const pathname = usePathname();
  const [version, setVersion] = useState("");
  const [isolationState, setIsolationState] = useState<IsolationState>({ isolation: null, failures: 0 });
  const isolation = displayedIsolation(isolationState);
  // Only the newest refresh may update the state: a slow answer must not overwrite a later one.
  const refreshSeq = useRef(0);
  const [pwOpen, setPwOpen] = useState(false);

  // 403 reactions from http(): forbidden_role is an admin-only action (the session stays), password_change_required
  // opens the change-password dialog (the account may only call /auth/me and /auth/change-password until it did).
  useEffect(() => {
    const onAccess = (e: Event) => {
      const kind = (e as CustomEvent<string>).detail;
      if (kind === "forbidden_role") toast.error("This action needs the administrator role");
      if (kind === "password_change_required") setPwOpen(true);
    };
    window.addEventListener("artex:access", onAccess);
    return () => window.removeEventListener("artex:access", onAccess);
  }, []);
  useEffect(() => {
    if (currentUser.mustChangePassword) setPwOpen(true);
  }, [currentUser.mustChangePassword]);

  useEffect(() => {
    api
      .health()
      .then((h) => setVersion((h.version ?? "").replace(/^v(?=\d)/, "")))
      .catch(() => setVersion(""));
  }, []);

  // The status is read again every minute and when the window gets focus. A failed read keeps the
  // last known status; after two in a row the banner says the status is unknown instead of hiding.
  const refreshIsolation = useCallback(() => {
    const seq = ++refreshSeq.current;
    api
      .stats()
      .then((s) => {
        if (seq === refreshSeq.current)
          setIsolationState((prev) => nextIsolationState(prev, { ok: true, isolation: s.tool_isolation }));
      })
      .catch((e) => {
        console.warn("isolation status unavailable", e);
        if (seq === refreshSeq.current) setIsolationState((prev) => nextIsolationState(prev, { ok: false }));
      });
  }, []);

  useEffect(() => {
    refreshIsolation();
    const timer = window.setInterval(refreshIsolation, ISOLATION_POLL_MS);
    window.addEventListener("focus", refreshIsolation);
    return () => {
      window.clearInterval(timer);
      window.removeEventListener("focus", refreshIsolation);
    };
  }, [refreshIsolation]);

  // System pages need the administrator role. The page is not mounted for anyone else, so it makes no System calls.
  // While the role is unknown nothing is mounted either (fail closed).
  const allowed = canViewPath(pathname, currentUser.role);
  const guarded = !allowed ? (
    currentUser.role === null ? (
      <div role="status" className="py-24 text-center text-muted-foreground text-sm">
        Checking permissions…
      </div>
    ) : (
      <NotAllowed what="This System page" />
    )
  ) : null;
  const content = guarded ?? children;
  const pwDialog = (
    <ChangePasswordDialog open={pwOpen} onOpenChange={setPwOpen} forced={currentUser.mustChangePassword} />
  );

  if (isFullBleed(pathname)) {
    return (
      <>
        {isolationBannerKind(isolation) !== "none" && (
          <div className="px-4 pt-4">
            <IsolationBanner isolation={isolation} />
          </div>
        )}
        {content}
        {pwDialog}
      </>
    );
  }

  return (
    <>
      <header
        className={cn(
          "flex h-12 shrink-0 items-center gap-2 border-b transition-[width,height] ease-linear group-has-data-[collapsible=icon]/sidebar-wrapper:h-12",
          "[html[data-navbar-style=sticky]_&]:sticky [html[data-navbar-style=sticky]_&]:top-0 [html[data-navbar-style=sticky]_&]:z-50 [html[data-navbar-style=sticky]_&]:overflow-hidden [html[data-navbar-style=sticky]_&]:rounded-t-[inherit] [html[data-navbar-style=sticky]_&]:bg-background/50 [html[data-navbar-style=sticky]_&]:backdrop-blur-md",
        )}
      >
        <div className="flex w-full items-center justify-between px-4 lg:px-6">
          <div className="flex items-center gap-1 lg:gap-2">
            <SidebarTrigger className="-ml-1" />
            <Separator
              orientation="vertical"
              className="mx-2 data-[orientation=vertical]:h-4 data-[orientation=vertical]:self-center"
            />
            <SearchDialog />
          </div>
          <div className="flex items-center gap-2">
            {version && (
              <span className="font-medium text-muted-foreground text-xs tabular-nums">Version · {version}</span>
            )}
            <LayoutControls />
            <ThemeSwitcher />
            <AccountSwitcher users={[currentUser]} />
          </div>
        </div>
      </header>
      <div className="min-h-0 min-w-0 flex-1 overflow-x-clip p-4 has-data-[content-padding=false]:p-0 md:p-6 md:has-data-[content-padding=false]:p-0">
        <IsolationBanner isolation={isolation} />
        {content}
      </div>
      {pwDialog}
    </>
  );
}

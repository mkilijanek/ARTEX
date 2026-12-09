"use client";

import { useEffect, useSyncExternalStore } from "react";

import { api } from "@/lib/api";
import { auth, type CurrentUser, type Me } from "@/lib/auth";

// Before /api/auth/me has answered the user is a placeholder with NO role: every role check fails closed.
const LOADING: CurrentUser = {
  id: "",
  name: "",
  username: "",
  email: "",
  avatar: "",
  role: null,
  mustChangePassword: false,
};

let inflight: Promise<Me | null> | null = null;

// loadMe reads the authoritative account once per page load (and again on demand). A failure leaves the role unknown.
export function loadMe(force = false): Promise<Me | null> {
  if (!force && auth.getMe()) return Promise.resolve(auth.getMe());
  if (!inflight) {
    inflight = api
      .me()
      .then((m) => {
        auth.setMe(m);
        return m;
      })
      .catch(() => null)
      .finally(() => {
        inflight = null;
      });
  }
  return inflight;
}

let cached: { me: Me | null; user: CurrentUser } = { me: null, user: LOADING };

function snapshot(): CurrentUser {
  const m = auth.getMe();
  if (m !== cached.me) cached = { me: m, user: auth.getCurrentUser() ?? LOADING };
  return cached.user;
}

export function useCurrentUser(): CurrentUser {
  const user = useSyncExternalStore(auth.subscribeMe, snapshot, () => LOADING);
  useEffect(() => {
    void loadMe();
  }, []);
  return user;
}

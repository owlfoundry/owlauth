import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { createContext, useCallback, useContext, useEffect, useRef, useState } from "react";
import type { ReactNode } from "react";
import { flushSync } from "react-dom";

import { verifyControlKey } from "../api/client";
import type { ControlApi, ControlSession, Schema } from "../api/client";

type SessionStatus = "locked" | "verifying" | "denied";
interface Unlocked {
  readonly status: "unlocked";
  readonly api: ControlApi;
  readonly system: Schema<"SystemCapabilities">;
  readonly queries: QueryClient;
}

type State = Unlocked | { readonly status: SessionStatus };
interface SessionContext {
  readonly state: State;
  readonly unlock: (input: string) => Promise<void>;
  readonly lock: () => void;
}

const Context = createContext<SessionContext | null>(null);

export function ControlSessionProvider({ children }: { readonly children: ReactNode }) {
  const [state, setState] = useState<State>({ status: "locked" });
  const active = useRef<{ session: ControlSession; queries: QueryClient } | null>(null);
  const current = useRef<AbortController | null>(null);
  const clear = useCallback(() => {
    current.current?.abort();
    current.current = null;
    if (active.current !== null) {
      active.current.session.dispose();
      void active.current.queries.cancelQueries();
      active.current.queries.clear();
      active.current = null;
    }
  }, []);
  const lock = useCallback(() => {
    clear();
    setState({ status: "locked" });
  }, [clear]);

  useEffect(() => {
    const hide = () => {
      flushSync(lock);
    };
    const show = (event: PageTransitionEvent) => {
      if (event.persisted) flushSync(lock);
    };
    window.addEventListener("pagehide", hide);
    window.addEventListener("pageshow", show);
    return () => {
      window.removeEventListener("pagehide", hide);
      window.removeEventListener("pageshow", show);
      clear();
    };
  }, [clear, lock]);

  async function unlock(input: string) {
    clear();
    const attempt = new AbortController();
    current.current = attempt;
    setState({ status: "verifying" });
    try {
      const result = await verifyControlKey(input, {
        signal: attempt.signal,
        onUnauthorized() {
          if (current.current !== attempt) return;
          clear();
          setState({ status: "denied" });
        },
      });
      if (current.current !== attempt) {
        result.session.dispose();
        return;
      }
      const queries = new QueryClient({
        defaultOptions: {
          queries: { retry: false, staleTime: 15_000 },
          mutations: { retry: false },
        },
      });
      active.current = { session: result.session, queries };
      setState({ status: "unlocked", api: result.session.api, system: result.system, queries });
    } catch {
      if (current.current !== attempt) return;
      clear();
      setState({ status: "denied" });
    }
  }

  return (
    <Context.Provider value={{ state, lock, unlock }}>
      {state.status === "unlocked" ? (
        <QueryClientProvider client={state.queries}>{children}</QueryClientProvider>
      ) : (
        children
      )}
    </Context.Provider>
  );
}

export function useControlSession(): SessionContext {
  const context = useContext(Context);
  if (context === null) throw new Error("ControlSessionProvider is missing");
  return context;
}

export function useUnlocked(): Unlocked {
  const { state } = useControlSession();
  if (state.status !== "unlocked") throw new Error("Control session is locked");
  return state;
}

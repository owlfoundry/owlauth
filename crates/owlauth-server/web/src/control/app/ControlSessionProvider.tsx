import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { createContext, useCallback, useContext, useEffect, useRef, useState } from "react";
import type { ReactNode } from "react";

import { createControlClient, requestConsoleSession, sessionCapabilities } from "../api/client";
import { ControlRequestError } from "../api/errors";
import type { ControlApi, ControlSession, Schema } from "../api/client";

type SessionStatus =
  | "checking"
  | "locked"
  | "verifying"
  | "denied"
  | "networkError"
  | "unavailable"
  | "locking"
  | "lockFailed";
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
  const [state, setState] = useState<State>({ status: "checking" });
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
    setState({ status: "locking" });
    const attempt = new AbortController();
    current.current = attempt;
    void requestConsoleSession("DELETE", undefined, attempt.signal).then(
      (response) => {
        if (current.current === attempt)
          setState({ status: response.ok ? "locked" : "lockFailed" });
      },
      () => {
        if (current.current === attempt) setState({ status: "lockFailed" });
      },
    );
  }, [clear]);

  const establish = useCallback(
    async (attempt: AbortController, exchange?: Promise<Response>) => {
      const session = createControlClient({
        signal: attempt.signal,
        onUnauthorized() {
          if (current.current === attempt && active.current !== null) {
            clear();
            setState({ status: "locked" });
          }
        },
      });
      let response: Response | undefined;
      try {
        response =
          exchange === undefined
            ? (
                await session.api.GET("/v1/system", {
                  // Preserve the HTTP status without requiring the API middleware to parse the response body.
                  parseAs: "stream",
                })
              ).response
            : await exchange;
        const system = await sessionCapabilities(response);
        if (current.current !== attempt) {
          session.dispose();
          return;
        }
        const queries = new QueryClient({
          defaultOptions: {
            queries: { retry: false, staleTime: 15_000 },
            mutations: { retry: false },
          },
        });
        active.current = { session, queries };
        setState({ status: "unlocked", api: session.api, system, queries });
      } catch (error) {
        session.dispose();
        if (current.current !== attempt) return;
        clear();
        const unauthorized = error instanceof ControlRequestError && error.status === 401;
        setState({
          status: unauthorized
            ? exchange === undefined
              ? "locked"
              : "denied"
            : response === undefined
              ? "networkError"
              : "unavailable",
        });
      }
    },
    [clear],
  );

  useEffect(() => {
    const attempt = new AbortController();
    current.current = attempt;
    void establish(attempt);
    return clear;
  }, [clear, establish]);

  function unlock(input: string): Promise<void> {
    clear();
    const attempt = new AbortController();
    current.current = attempt;
    setState({ status: "verifying" });
    return establish(
      attempt,
      requestConsoleSession("POST", JSON.stringify({ operator_key: input }), attempt.signal),
    );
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

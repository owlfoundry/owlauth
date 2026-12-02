import { useInfiniteQuery, useQuery } from "@tanstack/react-query";
import type { QueryKey } from "@tanstack/react-query";

import { useUnlocked } from "../app/ControlSessionProvider";
import { read } from "./client";
import type { ControlApi } from "./client";
import { projectParams, projectPath, projectsPath } from "./paths";

export const keys = {
  projects: ["projects"] as const,
  deployment: (resource: string) => ["deployment", resource] as const,
  project: (id: string) => ["projects", id] as const,
  resource: (projectId: string, resource: string, ...ids: string[]) =>
    ["projects", projectId, resource, ...ids] as const,
};

export function useRead<T>(
  key: QueryKey,
  query: (api: ControlApi, signal: AbortSignal) => Promise<T>,
  enabled = true,
) {
  const { api } = useUnlocked();
  return useQuery({ queryKey: key, queryFn: ({ signal }) => query(api, signal), enabled });
}

export interface Page<T> {
  readonly items: readonly T[];
  readonly next_cursor?: string | null;
}
export function usePages<T>(
  key: QueryKey,
  query: (api: ControlApi, signal: AbortSignal, cursor: string) => Promise<Page<T>>,
  enabled = true,
  live = false,
) {
  const { api } = useUnlocked();
  const result = useInfiniteQuery({
    queryKey: key,
    queryFn: ({ pageParam, signal }) => query(api, signal, pageParam),
    initialPageParam: "",
    getNextPageParam: (last) => last.next_cursor ?? undefined,
    refetchInterval: live ? 5_000 : false,
    enabled,
  });
  return { ...result, items: result.data?.pages.flatMap((page) => page.items) ?? [] };
}

export function cursorQuery(cursor: string) {
  return { limit: 50, ...(cursor === "" ? {} : { cursor }) };
}

export function useProjects() {
  return usePages([...keys.projects, "directory"], (api, signal, cursor) =>
    read(api.GET(projectsPath, { signal, params: { query: cursorQuery(cursor) } })),
  );
}

export function useProject(projectId: string) {
  return useRead(keys.project(projectId), (api, signal) =>
    read(api.GET(projectPath, { signal, params: projectParams(projectId) })),
  );
}

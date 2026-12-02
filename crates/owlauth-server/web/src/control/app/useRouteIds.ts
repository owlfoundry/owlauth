import { useParams } from "react-router";

export function useRouteId(name: "projectId" | "applicationId" | "userId"): string {
  const id = useParams()[name];
  if (!id) throw new Error("The route is missing a resource identifier");
  return id;
}

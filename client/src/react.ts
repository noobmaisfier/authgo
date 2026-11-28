import { useEffect, useSyncExternalStore } from "react";
import type { AuthClient } from "./index.js";
import type { SessionState } from "./types.js";

/**
 * const { data, isPending } = useSession(authClient);
 * data = { session, user } | null
 */
export function useSession(client: AuthClient): SessionState & { refetch: () => Promise<void> } {
  const state = useSyncExternalStore(client.session.subscribe, client.session.get, client.session.get);
  useEffect(() => {
    client.session.ensureLoaded();
  }, [client]);
  return { ...state, refetch: client.session.refresh };
}

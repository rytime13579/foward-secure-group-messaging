import { lazy, Suspense, useCallback, useEffect, useState } from "react";
import type { FormEvent } from "react";
import { PendingSignIn } from "./BrowserSignIn";
import {
  authenticate, BrowserAuthError, enrollBrowser, getSession, renewSession, signOut,
} from "./chat/browserAuth";
import type { BrowserSession } from "./chat/browserAuth";

const GroupChatPanel = lazy(async () => ({ default: (await import("./GroupChatPanel")).GroupChatPanel }));

export function Account({ securityAvailable }: { securityAvailable: boolean }) {
  const [session, setSession] = useState<BrowserSession | null>(null);
  const [busy, setBusy] = useState(true);
  const [error, setError] = useState("");
  const [mode, setMode] = useState<"signin" | "signup">("signin");
  const clearSession = useCallback(() => {
    setSession(null);
    setMode("signin");
  }, []);

  function handleError(problem: unknown) {
    if (problem instanceof BrowserAuthError && problem.status === 401) {
      clearSession();
    }
    setError(problem instanceof Error ? problem.message : "The account request failed.");
  }

  async function enter(current: BrowserSession) {
    setSession(current.pending_login ? current : await enrollBrowser(current));
  }

  useEffect(() => {
    if (!securityAvailable) return;
    let active = true;
    let timer: number | undefined;
    async function resume() {
      try {
        const current = await getSession();
        const bound = current.pending_login ? current : await enrollBrowser(current);
        if (active) setSession(bound);
      } catch (problem) {
        if (!active) return;
        if (problem instanceof TypeError || (problem instanceof BrowserAuthError && problem.status >= 500)) {
          timer = window.setTimeout(() => void resume(), 2_000);
          return;
        }
        if (!(problem instanceof BrowserAuthError && problem.status === 401)) handleError(problem);
      }
      if (active) setBusy(false);
    }
    void resume();
    return () => {
      active = false;
      window.clearTimeout(timer);
    };
  }, [securityAvailable]);

  async function perform(action: () => Promise<void>) {
    setBusy(true);
    setError("");
    try {
      await action();
    } catch (problem) {
      handleError(problem);
    } finally {
      setBusy(false);
    }
  }

  function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const form = event.currentTarget;
    const fields = new FormData(form);
    void perform(async () => {
      const current = await authenticate(mode, String(fields.get("username")), String(fields.get("password")));
      form.reset();
      await enter(current);
    });
  }

  function leave() {
    return perform(async () => {
      await signOut();
      clearSession();
    });
  }

  if (session?.pending_login) {
    return <PendingSignIn initial={session.pending_login} onFinished={setSession} onCancel={clearSession} />;
  }

  if (session) {
    return (
      <Suspense fallback={<main className="sign-in" role="status">Opening group chat…</main>}>
        <GroupChatPanel key={session.device_id} session={session} sessionEnded={clearSession} accountError={error}>
          <section className="people-panel" aria-label="Account">
            <h2>Account</h2>
            <p>Device ID <code>{session.device_id}</code></p>
            <div className="actions">
              <button disabled={busy} onClick={() => void perform(async () => setSession(await renewSession()))}>Renew session</button>
              <button disabled={busy} onClick={() => void leave()}>Sign out</button>
            </div>
          </section>
        </GroupChatPanel>
      </Suspense>
    );
  }

  return (
    <main className="sign-in">
      <h1>Group Chat</h1>
      <p role="status">Browser encryption is {securityAvailable ? "ready" : "unavailable"}.</p>
      {error && <p role="alert">{error}</p>}
      {securityAvailable && (
        <form onSubmit={submit}>
          <label>Username <input name="username" autoComplete="username" required /></label>
          <label>Password <input name="password" type="password" autoComplete={mode === "signup" ? "new-password" : "current-password"} required minLength={8} maxLength={128} /></label>
          <div className="actions">
            <button disabled={busy} type="submit">{mode === "signup" ? "Register" : "Sign in"}</button>
            <button disabled={busy} type="button" onClick={() => setMode(mode === "signup" ? "signin" : "signup")}>
              {mode === "signup" ? "Use an existing account" : "Create account"}
            </button>
          </div>
        </form>
      )}
    </main>
  );
}

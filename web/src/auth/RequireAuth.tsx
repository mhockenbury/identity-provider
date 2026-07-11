// RequireAuth is a route guard. If the user isn't authenticated yet,
// it triggers a redirect to the IdP and renders a placeholder. Once
// authenticated, it renders its children.
//
// Kept dumb on purpose — all the state lives inside react-oidc-context's
// AuthProvider. This is just a ~15-line UX wrapper.

import { useAuth } from "react-oidc-context";
import { useEffect, useRef } from "react";
import type { ReactNode } from "react";

export function RequireAuth({ children }: Readonly<{children: ReactNode}>) {
  const auth = useAuth();

  // Kick off the sign-in redirect from an effect, NOT during render.
  // signinRedirect() mutates AuthProvider state; calling it in the render
  // body triggers a setState-in-render on another component (React warns,
  // and the redirect races the first paint → a transient "network error"
  // that clears on retry). The ref guards against a double-trigger from
  // StrictMode's double-invoke or a re-render before the redirect lands.
  const triggered = useRef(false);
  const needsSignin =
    !auth.isLoading &&
    !auth.isAuthenticated &&
    !auth.error &&
    auth.activeNavigator === undefined;

  useEffect(() => {
    if (needsSignin && !triggered.current) {
      triggered.current = true;
      void auth.signinRedirect();
    }
  }, [needsSignin, auth]);

  // A redirect navigator being active counts as "loading" — we're mid
  // sign-in, don't flash anything else.
  if (
    auth.isLoading ||
    auth.activeNavigator === "signinSilent" ||
    auth.activeNavigator === "signinRedirect"
  ) {
    return <CenteredMessage>Loading…</CenteredMessage>;
  }

  if (auth.error) {
    return (
      <CenteredMessage>
        <p className="text-red-600">Auth error: {auth.error.message}</p>
        <button
          onClick={() => {
            triggered.current = true;
            void auth.signinRedirect();
          }}
          className="mt-4 rounded bg-blue-600 px-4 py-2 text-white hover:bg-blue-700"
        >
          Try again
        </button>
      </CenteredMessage>
    );
  }

  if (!auth.isAuthenticated) {
    // The effect above is driving the redirect; just show a placeholder.
    return <CenteredMessage>Redirecting to sign in…</CenteredMessage>;
  }

  return <>{children}</>;
}

function CenteredMessage({ children }: Readonly<{children: ReactNode}>) {
  return (
    <div className="flex h-full items-center justify-center">
      <div className="text-center text-gray-600">{children}</div>
    </div>
  );
}

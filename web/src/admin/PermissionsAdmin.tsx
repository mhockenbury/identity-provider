// Permission inspector: the READ surface over OpenFGA. Two modes —
//   • By user     → what can this user access? (ListObjects)
//   • By resource → who can touch this resource? (ListUsers)
// Each result row is labelled direct vs inherited. See
// docs/authz-control-plane.md.

import { useQuery } from "@tanstack/react-query";
import { useState } from "react";
import {
  type AdminUser,
  type PermissionRow,
  listPermissionsByResource,
  listPermissionsByUser,
  listUsers,
} from "./api";
import { useAuthedFetch } from "../auth/useAuthedFetch";

type Mode = "user" | "resource";

export function PermissionsAdmin() {
  const [mode, setMode] = useState<Mode>("user");
  // `input` is the live field value; `query` is the value we've committed
  // to (on submit). Splitting them keeps the FGA fan-out off every
  // keystroke — it only fires when the admin actually searches.
  const [input, setInput] = useState("");
  const [query, setQuery] = useState("");

  // Switching mode clears the field + results — a UUID and a "type:id"
  // aren't interchangeable, so carrying one over would just error.
  function switchMode(next: Mode) {
    setMode(next);
    setInput("");
    setQuery("");
  }

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-xl font-semibold">Permissions</h1>
        <p className="mt-1 text-sm text-gray-600">
          Inspect effective permissions resolved by OpenFGA — including
          grants inherited via folder ownership, parent folders, and group
          membership.
        </p>
      </div>

      <div className="flex items-center gap-2 border-b border-gray-200 pb-3">
        <ModeTab active={mode === "user"} onClick={() => switchMode("user")}>
          By user
        </ModeTab>
        <ModeTab
          active={mode === "resource"}
          onClick={() => switchMode("resource")}
        >
          By resource
        </ModeTab>
      </div>

      {mode === "user" ? (
        <UserSearch input={input} setInput={setInput} onSubmit={setQuery} />
      ) : (
        <ResourceSearch
          input={input}
          setInput={setInput}
          onSubmit={setQuery}
        />
      )}

      {query && <Results mode={mode} query={query} />}
    </div>
  );
}

// --- search forms ---

function UserSearch({
  input,
  setInput,
  onSubmit,
}: Readonly<{
  input: string;
  setInput: (v: string) => void;
  onSubmit: (v: string) => void;
}>) {
  const fetch = useAuthedFetch();
  // Offer the known users as a datalist so the admin picks by email
  // instead of hand-copying a UUID. We submit the id, not the email.
  const users = useQuery({
    queryKey: ["admin", "users"],
    queryFn: () => listUsers(fetch),
  });

  const [email, setEmail] = useState("");

  function resolveAndSubmit(e: React.FormEvent) {
    e.preventDefault();
    // If the field matches a known email, submit that user's id; else
    // treat the raw input as a UUID (the API validates it).
    const match = users.data?.find(
      (u: AdminUser) => u.email === email.trim(),
    );
    const value = match ? match.id : input.trim();
    onSubmit(value);
  }

  return (
    <form onSubmit={resolveAndSubmit} className="flex flex-wrap items-end gap-2">
      <label className="flex flex-col text-sm">
        <span className="mb-1 text-gray-600">User (email or UUID)</span>
        <input
          list="admin-users"
          placeholder="alice@example.com"
          value={email || input}
          onChange={(e) => {
            setEmail(e.target.value);
            setInput(e.target.value);
          }}
          className="w-80 rounded border border-gray-300 px-2 py-1"
        />
        <datalist id="admin-users">
          {users.data?.map((u: AdminUser) => (
            <option key={u.id} value={u.email} />
          ))}
        </datalist>
      </label>
      <button
        type="submit"
        className="rounded bg-blue-600 px-3 py-1.5 text-sm font-medium text-white hover:bg-blue-700"
      >
        Inspect
      </button>
    </form>
  );
}

function ResourceSearch({
  input,
  setInput,
  onSubmit,
}: Readonly<{
  input: string;
  setInput: (v: string) => void;
  onSubmit: (v: string) => void;
}>) {
  return (
    <form
      onSubmit={(e) => {
        e.preventDefault();
        onSubmit(input.trim());
      }}
      className="flex flex-wrap items-end gap-2"
    >
      <label className="flex flex-col text-sm">
        <span className="mb-1 text-gray-600">Resource (type:id)</span>
        <input
          placeholder="document:d1"
          value={input}
          onChange={(e) => setInput(e.target.value)}
          className="w-80 rounded border border-gray-300 px-2 py-1 font-mono"
        />
      </label>
      <button
        type="submit"
        className="rounded bg-blue-600 px-3 py-1.5 text-sm font-medium text-white hover:bg-blue-700"
      >
        Inspect
      </button>
    </form>
  );
}

// --- results ---

function Results({
  mode,
  query,
}: Readonly<{ mode: Mode; query: string }>) {
  const fetch = useAuthedFetch();
  const q = useQuery({
    queryKey: ["admin", "permissions", mode, query],
    queryFn: () =>
      mode === "user"
        ? listPermissionsByUser(fetch, query)
        : listPermissionsByResource(fetch, query),
  });

  if (q.isLoading) {
    return <p className="text-sm text-gray-600">Loading…</p>;
  }
  if (q.error) {
    return <p className="text-sm text-red-600">Error: {String(q.error)}</p>;
  }
  const rows = q.data ?? [];
  if (rows.length === 0) {
    return (
      <p className="text-sm text-gray-600">
        No permissions found for <code>{query}</code>.
      </p>
    );
  }

  return (
    <table className="min-w-full divide-y divide-gray-200 rounded-lg border border-gray-200 bg-white text-sm">
      <thead className="bg-gray-50 text-left">
        <tr>
          <Th>User</Th>
          <Th>Relation</Th>
          <Th>Resource</Th>
          <Th>Source</Th>
        </tr>
      </thead>
      <tbody className="divide-y divide-gray-100">
        {rows.map((p: PermissionRow) => (
          <tr key={`${p.user}|${p.relation}|${p.resource}`}>
            <Td className="font-mono text-xs text-gray-900">{p.user}</Td>
            <Td>
              <span className="rounded-full bg-blue-100 px-2 py-0.5 text-xs font-medium text-blue-800">
                {p.relation}
              </span>
            </Td>
            <Td className="font-mono text-xs text-gray-900">{p.resource}</Td>
            <Td>
              <SourceBadge source={p.source} />
            </Td>
          </tr>
        ))}
      </tbody>
    </table>
  );
}

function SourceBadge({ source }: Readonly<{ source: PermissionRow["source"] }>) {
  if (source === "direct") {
    return (
      <span className="rounded-full bg-green-100 px-2 py-0.5 text-xs font-medium text-green-800">
        direct
      </span>
    );
  }
  return (
    <span
      className="rounded-full bg-gray-100 px-2 py-0.5 text-xs font-medium text-gray-600"
      title="Inherited via ownership, parent folder, or group membership"
    >
      inherited
    </span>
  );
}

// --- bits ---

function ModeTab({
  active,
  onClick,
  children,
}: Readonly<{
  active: boolean;
  onClick: () => void;
  children: React.ReactNode;
}>) {
  return (
    <button
      onClick={onClick}
      className={`rounded px-3 py-1.5 text-sm ${
        active
          ? "bg-blue-100 font-medium text-blue-900"
          : "text-gray-700 hover:bg-gray-100"
      }`}
    >
      {children}
    </button>
  );
}

function Th({ children }: Readonly<{ children: React.ReactNode }>) {
  return (
    <th className="px-4 py-2 text-xs font-semibold uppercase tracking-wide text-gray-600">
      {children}
    </th>
  );
}
function Td({
  children,
  className = "",
}: Readonly<{ children: React.ReactNode; className?: string }>) {
  return <td className={`px-4 py-2 ${className}`}>{children}</td>;
}

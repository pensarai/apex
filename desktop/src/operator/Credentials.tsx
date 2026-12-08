import { Button } from "@pensarai/design-system/ui/button";
import { Input } from "@pensarai/design-system/ui/input";
import { KeyRound, X } from "lucide-react";
import { useEffect, useRef } from "react";
import type { CredentialReference } from "../../../src/core/credentials";
import type { OperatorCredentialChange } from "./contract";
import "./credentials.css";

export function Credentials({
  credentials,
  started,
  busy,
  onChange,
  onClose,
}: {
  credentials: CredentialReference[];
  started: boolean;
  busy: boolean;
  onChange: (change: OperatorCredentialChange) => Promise<boolean>;
  onClose: () => void;
}) {
  const closeButton = useRef<HTMLButtonElement>(null);
  useEffect(() => {
    closeButton.current?.focus();
  }, []);
  return (
    <aside
      className="op-credentials"
      aria-label="Credentials"
      onKeyDown={(event) => {
        if (event.key === "Escape" && !event.defaultPrevented) {
          event.preventDefault();
          onClose();
        }
      }}
    >
      <header>
        <h2>
          <KeyRound size={14} aria-hidden="true" /> Credentials
        </h2>
        <Button
          ref={closeButton}
          size="icon-xs"
          variant="ghost"
          aria-label="Close credentials sidebar"
          onClick={onClose}
        >
          <X size={14} />
        </Button>
      </header>
      <div className="op-credentials-content">
        <p>
          {started
            ? "Credentials are saved with this local session and available to the agent on its next turn."
            : "Add target credentials before sending your first message. They will be saved with this local session when it starts."}{" "}
          Passwords and API keys stay hidden after you add them.
        </p>
        {credentials.length ? (
          <ul aria-label="Saved credentials">
            {credentials.map((credential) => (
              <li key={credential.id}>
                <div>
                  <strong>
                    {credential.username ||
                      credential.label ||
                      (credential.type === "api-key"
                        ? "API key"
                        : "Credential")}
                  </strong>
                  <span>
                    {[credential.type, credential.role]
                      .filter(Boolean)
                      .join(" · ")}
                  </span>
                  {credential.loginUrl && <span>{credential.loginUrl}</span>}
                  {credential.context && <span>{credential.context}</span>}
                </div>
                <Button
                  size="xs"
                  disabled={busy}
                  onClick={() =>
                    void onChange({ type: "remove", id: credential.id })
                  }
                >
                  Remove
                </Button>
              </li>
            ))}
          </ul>
        ) : (
          <p>No credentials added.</p>
        )}
        <form
          onSubmit={async (event) => {
            event.preventDefault();
            const form = event.currentTarget;
            const data = new FormData(form);
            const field = (name: string) => String(data.get(name) ?? "");
            if (
              await onChange({
                type: "add",
                credential: {
                  username: field("username"),
                  password: field("password"),
                  apiKey: field("apiKey"),
                  loginUrl: field("loginUrl"),
                  role: field("role"),
                  context: field("context"),
                },
              })
            )
              form.reset();
          }}
        >
          <h3>Add credential</h3>
          <fieldset disabled={busy}>
            <label>
              Login URL
              <Input
                name="loginUrl"
                type="url"
                placeholder="https://app.example.com/login"
              />
            </label>
            <label>
              Username or email
              <Input name="username" autoComplete="off" />
            </label>
            <label>
              Password
              <Input
                name="password"
                type="password"
                autoComplete="new-password"
              />
            </label>
            <label>
              API key
              <Input name="apiKey" type="password" autoComplete="off" />
            </label>
            <label>
              Role
              <Input name="role" placeholder="Admin, user, read-only…" />
            </label>
            <label>
              Usage notes
              <Input name="context" placeholder="When to use this credential" />
            </label>
            <Button size="sm" type="submit">
              Add credential
            </Button>
          </fieldset>
        </form>
      </div>
    </aside>
  );
}

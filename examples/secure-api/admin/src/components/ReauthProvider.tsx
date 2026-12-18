import { Loader2, ShieldCheck } from "lucide-react";
import * as React from "react";

import { Alert } from "./ui/alert";
import { Button } from "./ui/button";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "./ui/dialog";
import { useI18n } from "../lib/i18n";
import { Input } from "./ui/input";
import { Label } from "./ui/label";
import {
  ApiError,
  errorMessage,
  reauthenticate,
  verifyReauthMfa,
} from "../lib/api";

interface PendingAction {
  action: () => Promise<unknown>;
  resolve: (value: unknown) => void;
  reject: (reason: unknown) => void;
}

interface ReauthContextValue {
  run: <T>(action: () => Promise<T>) => Promise<T>;
}

const ReauthContext = React.createContext<ReauthContextValue | null>(null);

export function ReauthProvider({ children }: { children: React.ReactNode }) {
  const { t } = useI18n();
  const pending = React.useRef<PendingAction | null>(null);
  const [open, setOpen] = React.useState(false);
  const [password, setPassword] = React.useState("");
  const [challenge, setChallenge] = React.useState<string | null>(null);
  const [code, setCode] = React.useState("");
  const [loading, setLoading] = React.useState(false);
  const [error, setError] = React.useState<string | null>(null);

  const reset = React.useCallback(() => {
    setPassword("");
    setChallenge(null);
    setCode("");
    setError(null);
    setLoading(false);
  }, []);

  const cancel = React.useCallback(() => {
    const current = pending.current;
    pending.current = null;
    setOpen(false);
    reset();
    current?.reject(new Error(t("Re-authentication cancelled.")));
  }, [reset]);

  const finish = React.useCallback(async () => {
    const current = pending.current;
    pending.current = null;
    setOpen(false);
    reset();
    if (!current) {
      return;
    }
    try {
      const result = await current.action();
      current.resolve(result);
    } catch (caught) {
      current.reject(caught);
    }
  }, [reset]);

  const run = React.useCallback(
    async <T,>(action: () => Promise<T>): Promise<T> => {
      try {
        return await action();
      } catch (caught) {
        if (caught instanceof ApiError && caught.code === "reauthentication_required") {
          reset();
          setOpen(true);
          return new Promise<T>((resolve, reject) => {
            pending.current = {
              action,
              resolve: (value) => resolve(value as T),
              reject,
            };
          });
        }
        throw caught;
      }
    },
    [reset],
  );

  const submitPassword = async (event: React.FormEvent) => {
    event.preventDefault();
    if (loading) {
      return;
    }
    setError(null);
    if (!password) {
      setError(t("Enter your password."));
      return;
    }
    setLoading(true);
    try {
      const response = await reauthenticate(password);
      if (response.mfaRequired && response.challenge) {
        setChallenge(response.challenge);
        setPassword("");
        setCode("");
      } else {
        await finish();
      }
    } catch (caught) {
      setError(errorMessage(caught));
    } finally {
      setLoading(false);
    }
  };

  const submitCode = async (event: React.FormEvent) => {
    event.preventDefault();
    if (loading || !challenge) {
      return;
    }
    setError(null);
    if (!code.trim()) {
      setError(t("Enter a code from your authenticator app or a recovery code."));
      return;
    }
    setLoading(true);
    try {
      await verifyReauthMfa(challenge, code.trim());
      await finish();
    } catch (caught) {
      const message =
        caught instanceof ApiError && caught.code === "unauthorized"
          ? "Invalid authentication code. Please start over."
          : errorMessage(caught);
      setChallenge(null);
      setCode("");
      setError(message);
    } finally {
      setLoading(false);
    }
  };

  const value = React.useMemo(() => ({ run }), [run]);

  return (
    <ReauthContext.Provider value={value}>
      {children}
      <Dialog
        open={open}
        onOpenChange={(next) => {
          if (!next && !loading) {
            cancel();
          }
        }}
      >
        <DialogContent className="z-[65] max-w-md">
          {!challenge ? (
            <>
              <DialogHeader>
                <div className="mb-2 flex h-10 w-10 items-center justify-center rounded-xl bg-orange-500/12 text-orange-700 dark:text-orange-300">
                  <ShieldCheck className="size-5" />
                </div>
                <DialogTitle>{t("Confirm it's you")}</DialogTitle>
                <DialogDescription>
                  {t("Re-enter your password to continue. Sensitive admin actions require a recent confirmation.")}
                </DialogDescription>
              </DialogHeader>
              {error ? (
                <Alert variant="destructive" className="mt-4">
                  <span>{error}</span>
                </Alert>
              ) : null}
              <form onSubmit={submitPassword} className="mt-5 space-y-4" noValidate>
                <div className="space-y-2">
                  <Label htmlFor="reauth-password">{t("Password")}</Label>
                  <Input
                    id="reauth-password"
                    type="password"
                    autoComplete="current-password"
                    autoFocus
                    value={password}
                    onChange={(event) => setPassword(event.target.value)}
                    disabled={loading}
                  />
                </div>
                <DialogFooter>
                  <Button variant="outline" disabled={loading} onClick={cancel}>
                    {t("Cancel")}
                  </Button>
                  <Button type="submit" disabled={loading}>
                    {loading ? <Loader2 className="animate-spin" /> : null}
                    {loading ? t("Confirming…") : t("Confirm")}
                  </Button>
                </DialogFooter>
              </form>
            </>
          ) : (
            <>
              <DialogHeader>
                <div className="mb-2 flex h-10 w-10 items-center justify-center rounded-xl bg-orange-500/12 text-orange-700 dark:text-orange-300">
                  <ShieldCheck className="size-5" />
                </div>
                <DialogTitle>{t("Confirm with your second factor")}</DialogTitle>
                <DialogDescription>
                  {t("Enter the 6-digit code from your authenticator app or one of your recovery codes. This step is single-use.")}
                </DialogDescription>
              </DialogHeader>
              {error ? (
                <Alert variant="destructive" className="mt-4">
                  <span>{error}</span>
                </Alert>
              ) : null}
              <form onSubmit={submitCode} className="mt-5 space-y-4" noValidate>
                <div className="space-y-2">
                  <Label htmlFor="reauth-code">{t("Authentication code")}</Label>
                  <Input
                    id="reauth-code"
                    autoComplete="one-time-code"
                    autoFocus
                    placeholder={t("123456 or recovery code")}
                    value={code}
                    onChange={(event) => setCode(event.target.value)}
                    disabled={loading}
                    className="font-mono tracking-wide"
                  />
                </div>
                <DialogFooter>
                  <Button variant="outline" disabled={loading} onClick={cancel}>
                    {t("Cancel")}
                  </Button>
                  <Button type="submit" disabled={loading}>
                    {loading ? <Loader2 className="animate-spin" /> : null}
                    {loading ? t("Verifying…") : t("Verify")}
                  </Button>
                </DialogFooter>
              </form>
            </>
          )}
        </DialogContent>
      </Dialog>
    </ReauthContext.Provider>
  );
}

export function useReauth(): ReauthContextValue {
  const context = React.useContext(ReauthContext);
  if (!context) {
    throw new Error("useReauth must be used within ReauthProvider");
  }
  return context;
}

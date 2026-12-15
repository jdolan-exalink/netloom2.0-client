import { Eye, EyeOff, Home, Minus, Network, Settings2, X, CheckCircle2, AlertTriangle, Info } from "lucide-react";
import { useState, type ButtonHTMLAttributes, type InputHTMLAttributes, type ReactNode } from "react";
import { useApp } from "../lib/app";

const cx = (...c: (string | false | null | undefined)[]) => c.filter(Boolean).join(" ");
export { cx };

/** Marca NETLoom: una "N" tejida con nodos, sobre el degradé cyan → índigo. */
export function LogoMark({ size = 28 }: { size?: number }) {
  return (
    <svg width={size} height={size} viewBox="0 0 32 32" aria-hidden>
      <defs>
        <linearGradient id="nl-g" x1="0" y1="0" x2="1" y2="1">
          <stop offset="0" stopColor="#3D72FF" />
          <stop offset="1" stopColor="#1F4CC4" />
        </linearGradient>
      </defs>
      <rect width="32" height="32" rx="16" fill="url(#nl-g)" />
      <path d="M10 22V10l12 12V10" fill="none" stroke="white" strokeWidth="2.4" strokeLinecap="round" strokeLinejoin="round" />
      <path d="M10 16h12" stroke="white" strokeOpacity=".45" strokeWidth="1.6" strokeLinecap="round" />
      {[
        [10, 10],
        [10, 22],
        [22, 10],
        [22, 22],
      ].map(([x, y]) => (
        <circle key={`${x}-${y}`} cx={x} cy={y} r="2.3" fill="white" />
      ))}
    </svg>
  );
}

export function TitleBar() {
  const { be, snap } = useApp();
  return (
    <header
      data-tauri-drag-region
      onMouseDown={(e) => {
        if ((e.target as HTMLElement).closest("button")) return;
        if (e.button === 0) be.window.startDrag();
      }}
      className="relative z-10 flex h-12 shrink-0 select-none items-center justify-between pl-4 pr-1.5"
    >
      <div className="pointer-events-none flex items-center gap-2.5">
        <LogoMark size={20} />
        <span className="text-[12px] font-semibold text-slate-500 dark:text-slate-400">NETLoom VPN</span>
        {snap.demo && (
          <span className="rounded-full bg-amber-500/15 px-2 py-0.5 text-[11px] font-semibold text-amber-600 dark:text-amber-400">
            Demo
          </span>
        )}
      </div>
      {/* En Android no hay ventana que minimizar ni bandeja: el sistema maneja la app. */}
      {snap.platform !== "android" && (
      <div className="flex items-center">
        <IconButton label="Minimizar" onClick={() => be.window.minimize()}>
          <Minus size={16} />
        </IconButton>
        <IconButton label="Cerrar (sigue activo en la bandeja)" onClick={() => be.window.hide()} danger>
          <X size={16} />
        </IconButton>
      </div>
      )}
    </header>
  );
}

export function IconButton({
  label,
  children,
  danger,
  className,
  ...rest
}: { label: string; danger?: boolean } & ButtonHTMLAttributes<HTMLButtonElement>) {
  return (
    <button
      type="button"
      title={label}
      aria-label={label}
      className={cx(
        "grid h-9 w-9 place-items-center rounded-xl text-slate-500 transition-colors hover:bg-slate-900/5 hover:text-slate-900 active:scale-95 dark:text-slate-400 dark:hover:bg-white/5 dark:hover:text-white",
        danger && "hover:!bg-red-500/10 hover:!text-red-500",
        className,
      )}
      {...rest}
    >
      {children}
    </button>
  );
}

export function BottomNav() {
  const { screen, go, state } = useApp();
  const tabs = [
    { key: "home", label: "Inicio", icon: Home },
    { key: "nodes", label: "Nodos", icon: Network },
    { key: "settings", label: "Ajustes", icon: Settings2 },
  ] as const;
  const current = screen.name === "edit" ? "nodes" : screen.name === "logs" ? "settings" : screen.name;
  return (
    <nav className="relative z-10 shrink-0 border-t border-slate-200/70 bg-slate-50/90 px-3 pb-3 pt-2 backdrop-blur dark:border-white/5 dark:bg-ink/80">
      <div className="grid grid-cols-3 gap-1">
        {tabs.map(({ key, label, icon: Icon }) => {
          const on = current === key;
          return (
            <button
              key={key}
              type="button"
              onClick={() => go({ name: key })}
              className={cx(
                "group flex flex-col items-center gap-1 rounded-2xl py-2 text-[11px] font-semibold transition-colors",
                on ? "text-cyan-600 dark:text-cyan-300" : "text-slate-500 hover:text-slate-800 dark:text-slate-400 dark:hover:text-slate-200",
              )}
            >
              <span
                className={cx(
                  "relative grid h-8 w-14 place-items-center rounded-full transition-all",
                  on ? "bg-cyan-500/10" : "group-hover:bg-slate-900/5 dark:group-hover:bg-white/5",
                )}
              >
                <Icon size={18} strokeWidth={on ? 2.4 : 2} />
                {key === "home" && state.state === "connected" && (
                  <span className="absolute right-3 top-1 h-2 w-2 rounded-full bg-emerald-400 ring-2 ring-white dark:ring-slate-950" />
                )}
              </span>
              {label}
            </button>
          );
        })}
      </div>
    </nav>
  );
}

export function ScreenHeader({ title, subtitle, left, right }: { title: string; subtitle?: string; left?: ReactNode; right?: ReactNode }) {
  return (
    <div className="flex items-center gap-2 px-5 pb-3 pt-1">
      {left}
      <div className="min-w-0 flex-1">
        <h1 className="truncate font-display text-xl font-extrabold tracking-tight text-slate-900 dark:text-white">{title}</h1>
        {subtitle && <p className="truncate text-xs font-medium text-slate-500 dark:text-slate-400">{subtitle}</p>}
      </div>
      {right}
    </div>
  );
}

export function Card({ children, className }: { children: ReactNode; className?: string }) {
  return (
    <div
      className={cx(
        "rounded-3xl border border-transparent bg-white shadow-[0_1px_3px_rgba(15,27,51,0.08)] dark:border-white/[.06] dark:bg-slate-900/70 dark:shadow-none",
        className,
      )}
    >
      {children}
    </div>
  );
}

export function SectionLabel({ children }: { children: ReactNode }) {
  return <p className="mb-2 px-2 text-xs font-semibold text-slate-500 dark:text-slate-400">{children}</p>;
}

export function Toggle({ checked, onChange, label }: { checked: boolean; onChange(v: boolean): void; label: string }) {
  return (
    <button
      type="button"
      role="switch"
      aria-checked={checked}
      aria-label={label}
      onClick={() => onChange(!checked)}
      className={cx(
        "relative h-6 w-11 shrink-0 rounded-full transition-colors",
        checked ? "bg-cyan-600 dark:bg-cyan-500" : "bg-slate-300 dark:bg-slate-700",
      )}
    >
      <span
        className={cx(
          "absolute left-0 top-0.5 h-5 w-5 rounded-full bg-white shadow transition-transform",
          checked ? "translate-x-[22px]" : "translate-x-0.5",
        )}
      />
    </button>
  );
}

export function Row({ icon, title, desc, control, onClick, tone }: { icon?: ReactNode; title: string; desc?: ReactNode; control?: ReactNode; onClick?(): void; tone?: string }) {
  const Comp = onClick ? "button" : "div";
  return (
    <Comp
      type={onClick ? "button" : undefined}
      onClick={onClick}
      className={cx(
        "flex w-full items-center gap-3 px-4 py-3.5 text-left",
        onClick && "transition-colors hover:bg-slate-900/[.03] dark:hover:bg-white/[.03]",
      )}
    >
      {icon && <span className={cx("grid h-9 w-9 shrink-0 place-items-center rounded-xl", tone ?? "bg-cyan-500/10 text-cyan-600 dark:text-cyan-400")}>{icon}</span>}
      <span className="min-w-0 flex-1">
        <span className="block text-sm font-semibold text-slate-900 dark:text-slate-100">{title}</span>
        {desc && <span className="mt-0.5 block text-[11px] leading-snug text-slate-500 dark:text-slate-400">{desc}</span>}
      </span>
      {control}
    </Comp>
  );
}

export function Divider() {
  return <div className="mx-4 h-px bg-slate-100 dark:bg-white/[.05]" />;
}

export function Segmented<T extends string>({ value, onChange, options }: { value: T; onChange(v: T): void; options: { value: T; label: string; tone?: "danger" }[] }) {
  return (
    <div className="grid gap-1 rounded-2xl bg-slate-100 p-1 dark:bg-slate-950/60" style={{ gridTemplateColumns: `repeat(${options.length}, minmax(0,1fr))` }}>
      {options.map((o) => {
        const on = o.value === value;
        return (
          <button
            key={o.value}
            type="button"
            onClick={() => onChange(o.value)}
            className={cx(
              "rounded-xl px-2 py-2 text-xs font-semibold transition-all",
              on
                ? o.tone === "danger"
                  ? "bg-red-500 text-white shadow"
                  : "bg-white text-slate-900 shadow-sm dark:bg-slate-800 dark:text-white"
                : "text-slate-500 hover:text-slate-800 dark:hover:text-slate-200",
            )}
          >
            {o.label}
          </button>
        );
      })}
    </div>
  );
}

export function Field({ label, hint, error, children }: { label: string; hint?: ReactNode; error?: string; children: ReactNode }) {
  return (
    <div className="block">
      <span className="mb-1.5 block px-1 text-xs font-semibold text-slate-600 dark:text-slate-400">{label}</span>
      {children}
      {error ? (
        <span className="mt-1.5 block px-1 text-[11px] font-medium text-red-500">{error}</span>
      ) : hint ? (
        <span className="mt-1.5 block px-1 text-[11px] leading-snug text-slate-500">{hint}</span>
      ) : null}
    </div>
  );
}

export const inputCls =
  "w-full rounded-xl border border-slate-200 bg-white px-3.5 py-3 text-sm font-medium text-slate-900 outline-none transition-shadow placeholder:text-slate-400 focus:border-cyan-600 focus:ring-4 focus:ring-cyan-500/15 dark:border-white/[.08] dark:bg-slate-950/60 dark:text-slate-100 dark:placeholder:text-slate-600";

export function TextInput(props: InputHTMLAttributes<HTMLInputElement>) {
  return <input {...props} className={cx(inputCls, props.className)} />;
}

export function PasswordInput(props: InputHTMLAttributes<HTMLInputElement>) {
  const [show, setShow] = useState(false);
  return (
    <div className="relative">
      <input {...props} type={show ? "text" : "password"} className={cx(inputCls, "pr-12")} />
      <button
        type="button"
        onClick={() => setShow(!show)}
        aria-label={show ? "Ocultar contraseña" : "Mostrar contraseña"}
        className="absolute right-2 top-1/2 grid h-8 w-8 -translate-y-1/2 place-items-center rounded-lg text-slate-400 hover:text-slate-700 dark:hover:text-slate-200"
      >
        {show ? <EyeOff size={17} /> : <Eye size={17} />}
      </button>
    </div>
  );
}

export function Button({
  children,
  variant = "primary",
  className,
  ...rest
}: { variant?: "primary" | "secondary" | "danger" | "ghost" } & ButtonHTMLAttributes<HTMLButtonElement>) {
  const v = {
    primary: "bg-cyan-600 text-white shadow-lg shadow-cyan-600/25 hover:bg-cyan-700 dark:bg-cyan-500 dark:hover:bg-cyan-400",
    secondary: "bg-white text-slate-900 shadow-[0_1px_3px_rgba(15,27,51,0.12)] hover:bg-slate-100 dark:bg-white/[.07] dark:text-white dark:shadow-none dark:hover:bg-white/[.12]",
    danger: "bg-red-500 text-white hover:bg-red-600",
    ghost: "text-slate-600 hover:bg-slate-900/5 dark:text-slate-300 dark:hover:bg-white/5",
  }[variant];
  return (
    <button
      type="button"
      {...rest}
      className={cx(
        "inline-flex items-center justify-center gap-2 rounded-full px-5 py-3 text-sm font-semibold transition-all active:scale-[.98] disabled:pointer-events-none disabled:opacity-50",
        v,
        className,
      )}
    >
      {children}
    </button>
  );
}

export function Badge({ children, tone = "slate" }: { children: ReactNode; tone?: "slate" | "cyan" | "amber" | "red" | "green" }) {
  const t = {
    slate: "bg-slate-500/10 text-slate-500 dark:text-slate-400",
    cyan: "bg-cyan-500/10 text-cyan-700 dark:text-cyan-400",
    amber: "bg-amber-500/15 text-amber-700 dark:text-amber-400",
    red: "bg-red-500/10 text-red-600 dark:text-red-400",
    green: "bg-emerald-500/10 text-emerald-700 dark:text-emerald-400",
  }[tone];
  return <span className={cx("inline-flex items-center gap-1 rounded-full px-2 py-0.5 text-[11px] font-semibold", t)}>{children}</span>;
}

export function Dialog({ open, icon, title, body, children }: { open: boolean; icon?: ReactNode; title: string; body?: ReactNode; children: ReactNode }) {
  if (!open) return null;
  return (
    <div className="absolute inset-0 z-50 flex items-end justify-center bg-slate-950/60 p-4 backdrop-blur-sm animate-fade-up">
      <div className="w-full rounded-[28px] border border-slate-200 bg-white p-6 text-center shadow-2xl dark:border-white/[.06] dark:bg-slate-900">
        {icon && <div className="mx-auto mb-4 grid h-14 w-14 place-items-center rounded-full bg-red-500/10 text-red-500">{icon}</div>}
        <h3 className="font-display text-lg font-extrabold text-slate-900 dark:text-white">{title}</h3>
        {body && <p className="mx-auto mt-2 max-w-[280px] text-xs leading-relaxed text-slate-500">{body}</p>}
        <div className="mt-6 grid gap-2">{children}</div>
      </div>
    </div>
  );
}

export function Toasts() {
  const { toasts } = useApp();
  return (
    <div className="pointer-events-none absolute inset-x-3 bottom-[88px] z-[60] flex flex-col items-center gap-2">
      {toasts.map((t) => {
        const Icon = t.tone === "ok" ? CheckCircle2 : t.tone === "error" ? AlertTriangle : Info;
        return (
          <div
            key={t.id}
            className={cx(
              "pointer-events-auto flex w-full items-start gap-2.5 rounded-2xl px-4 py-3 text-xs font-semibold shadow-xl animate-fade-up",
              t.tone === "error" ? "bg-red-500 text-white" : "bg-slate-900 text-white dark:bg-white dark:text-slate-900",
            )}
          >
            <Icon size={16} className={cx("mt-px shrink-0", t.tone === "ok" && "text-emerald-400 dark:text-emerald-600")} />
            <span className="leading-snug">{t.text}</span>
          </div>
        );
      })}
    </div>
  );
}

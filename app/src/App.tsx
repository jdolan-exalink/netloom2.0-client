import { TitleBar, Toasts } from "./components/ui";
import { AppProvider, useApp } from "./lib/app";
import { EditNode } from "./screens/EditNode";
import { Home } from "./screens/Home";
import { Logs } from "./screens/Logs";
import { Nodes } from "./screens/Nodes";
import { Settings } from "./screens/Settings";

function Shell() {
  const { screen } = useApp();
  return (
    <div className="relative flex h-full flex-col overflow-hidden bg-slate-50 text-slate-900 dark:bg-ink dark:text-slate-100">
      <TitleBar />
      <main key={screen.name} className="relative min-h-0 flex-1 animate-fade-up">
        {screen.name === "home" && <Home />}
        {screen.name === "nodes" && <Nodes />}
        {screen.name === "edit" && <EditNode id={screen.id} />}
        {screen.name === "settings" && <Settings />}
        {screen.name === "logs" && <Logs />}
      </main>
      <Toasts />
    </div>
  );
}

export default function App() {
  return (
    <AppProvider>
      <Shell />
    </AppProvider>
  );
}

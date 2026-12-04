import { createRoot } from 'react-dom/client';
import { registerSW } from 'virtual:pwa-register';
import App from './App.tsx';
import './index.css';

// Register PWA service worker for static app shell (API/WS routes remain strictly NetworkOnly)
if ('serviceWorker' in navigator) {
  registerSW({
    immediate: true,
    onRegisterError() {
      // Non-fatal in restricted iframe environments
    },
  });
}

createRoot(document.getElementById('root')!).render(<App />);

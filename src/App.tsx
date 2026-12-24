import React, { Suspense, lazy } from 'react';
import AuthGate from './components/AuthGate';
import { BrandLogo } from './components/BrandLogo';
import { Layout } from './components/Layout';
import { AppProvider, useApp } from './context/AppContext';
import { isTvScreen } from './tv/detect';

// Lazy-load all navigation pages for lightweight self-hosted performance
const OverviewPage = lazy(() => import('./pages/OverviewPage'));
const LiveThreatMapPage = lazy(() => import('./pages/LiveThreatMapPage'));
const SecurityEventsPage = lazy(() => import('./pages/SecurityEventsPage'));
const CaddyAnalyticsPage = lazy(() => import('./pages/CaddyAnalyticsPage'));
const FirewallAnalyticsPage = lazy(() => import('./pages/FirewallAnalyticsPage'));
const SshActivityPage = lazy(() => import('./pages/SshActivityPage'));
const IpIntelligencePage = lazy(() => import('./pages/IpIntelligencePage'));
const VpsServersPage = lazy(() => import('./pages/VpsServersPage'));
const SettingsPage = lazy(() => import('./pages/SettingsPage'));

// TVs load their own small dashboard; every other screen never downloads it.
const TvDashboard = lazy(() => import('./tv/TvDashboard'));
const tvScreen = isTvScreen();

const PageLoadingFallback: React.FC = () => (
  <div className="flex flex-col items-center justify-center min-h-[55vh] gap-3 text-slate-500 dark:text-slate-400">
    <BrandLogo size={44} className="opacity-90" />
    <div className="text-xs font-medium tracking-wide">Loading xLab Threat Monitor view...</div>
  </div>
);

const ActivePageRouter: React.FC = () => {
  const { currentPage } = useApp();

  return (
    <Suspense fallback={<PageLoadingFallback />}>
      {currentPage === 'overview' && <OverviewPage />}
      {currentPage === 'threat-map' && <LiveThreatMapPage />}
      {currentPage === 'events' && <SecurityEventsPage />}
      {currentPage === 'caddy' && <CaddyAnalyticsPage />}
      {currentPage === 'firewall' && <FirewallAnalyticsPage />}
      {currentPage === 'ssh' && <SshActivityPage />}
      {currentPage === 'ip-intel' && <IpIntelligencePage />}
      {currentPage === 'servers' && <VpsServersPage />}
      {currentPage === 'settings' && <SettingsPage />}
    </Suspense>
  );
};

export default function App() {
  return (
    <AuthGate>
      <AppProvider>
        {tvScreen ? (
          <Suspense fallback={<PageLoadingFallback />}>
            <TvDashboard />
          </Suspense>
        ) : (
          <Layout>
            <ActivePageRouter />
          </Layout>
        )}
      </AppProvider>
    </AuthGate>
  );
}

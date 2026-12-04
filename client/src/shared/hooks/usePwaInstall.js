import { useCallback, useEffect, useState } from 'react';

export function usePwaInstall(showToast) {
  const [deferredPrompt, setDeferredPrompt] = useState(null);
  const [isStandalone, setIsStandalone] = useState(() => {
    if (typeof window === 'undefined') return false;
    return window.matchMedia('(display-mode: standalone)').matches || window.navigator.standalone === true;
  });

  const isIos = typeof window !== 'undefined' && /iphone|ipad|ipod/i.test(window.navigator.userAgent);

  useEffect(() => {
    const onBeforeInstall = (e) => {
      e.preventDefault();
      setDeferredPrompt(e);
    };
    const onInstalled = () => {
      setDeferredPrompt(null);
      setIsStandalone(true);
      showToast?.('Aplikasi Terpasang', 'ServerPulse kini dapat dibuka langsung dari Home Screen.', 'success');
    };

    window.addEventListener('beforeinstallprompt', onBeforeInstall);
    window.addEventListener('appinstalled', onInstalled);
    return () => {
      window.removeEventListener('beforeinstallprompt', onBeforeInstall);
      window.removeEventListener('appinstalled', onInstalled);
    };
  }, [showToast]);

  const promptInstall = useCallback(async () => {
    if (deferredPrompt) {
      deferredPrompt.prompt();
      const choice = await deferredPrompt.userChoice;
      if (choice?.outcome === 'accepted') {
        setDeferredPrompt(null);
        return true;
      }
      return false;
    }

    if (isIos) {
      showToast?.('Install di iOS Safari', 'Ketuk ikon Share di browser lalu pilih Add to Home Screen.', 'info');
      return false;
    }

    showToast?.('Install Aplikasi HP', 'Buka menu browser lalu pilih Install App / Add to Home Screen (perlu HTTPS).', 'info');
    return false;
  }, [deferredPrompt, isIos, showToast]);

  return {
    canPromptNative: Boolean(deferredPrompt),
    isStandalone,
    isIos,
    promptInstall
  };
}

import React, { createContext, useContext, useState, useCallback, useRef } from 'react';
import { CheckCircle2, AlertTriangle, AlertCircle, Info, X } from 'lucide-react';

const ToastContext = createContext(null);

export function ToastProvider({ children }) {
  const [toasts, setToasts] = useState([]);
  const recentToastsRef = useRef(new Map());

  const dismissToast = useCallback((id) => {
    setToasts((prev) => prev.filter((t) => t.id !== id));
  }, []);

  const showToast = useCallback(({
    type = 'info',
    title,
    message,
    duration = 4000,
  }) => {
    if (!title && !message) return;

    // Deduplication key: prevent duplicate toasts within 2.5 seconds
    const dedupKey = `${type}::${title || ''}::${message || ''}`;
    const now = Date.now();
    const lastTime = recentToastsRef.current.get(dedupKey);

    if (lastTime && now - lastTime < 2500) {
      return;
    }
    recentToastsRef.current.set(dedupKey, now);

    // Clean up old deduplication cache
    if (recentToastsRef.current.size > 50) {
      for (const [k, time] of recentToastsRef.current.entries()) {
        if (now - time > 10000) {
          recentToastsRef.current.delete(k);
        }
      }
    }

    const id = `toast-${now}-${Math.random().toString(36).slice(2, 7)}`;
    const newToast = { id, type, title, message, duration };

    setToasts((prev) => [newToast, ...prev].slice(0, 5));

    if (duration && duration > 0) {
      setTimeout(() => {
        dismissToast(id);
      }, duration);
    }
  }, [dismissToast]);

  return (
    <ToastContext.Provider value={{ showToast, dismissToast }}>
      {children}

      {/* Modern Floating Toast Container (bottom-right) */}
      <div
        role="region"
        aria-live="polite"
        aria-label="Notifications"
        className="fixed bottom-5 right-5 z-[9999] flex flex-col-reverse gap-2.5 max-w-sm w-[calc(100vw-32px)] pointer-events-none"
      >
        {toasts.map((t) => {
          let IconComp = Info;
          let variantStyle = 'bg-[#171F2D]/95 text-[#F1F5F9] border-[#82A8FF]/40 shadow-xl';
          let iconColor = 'text-[#82A8FF]';

          if (t.type === 'success') {
            IconComp = CheckCircle2;
            variantStyle = 'bg-[#171F2D]/95 text-[#F1F5F9] border-[#34D399]/40 shadow-xl';
            iconColor = 'text-[#34D399]';
          } else if (t.type === 'error') {
            IconComp = AlertTriangle;
            variantStyle = 'bg-[#171F2D]/95 text-[#F1F5F9] border-[#FB7185]/45 shadow-xl';
            iconColor = 'text-[#FB7185]';
          } else if (t.type === 'warning') {
            IconComp = AlertCircle;
            variantStyle = 'bg-[#171F2D]/95 text-[#F1F5F9] border-[#FBBF24]/45 shadow-xl';
            iconColor = 'text-[#FBBF24]';
          }

          return (
            <div
              key={t.id}
              className={`pointer-events-auto p-3.5 rounded-xl border backdrop-blur-md flex items-start gap-3 transition-all duration-200 animate-in fade-in slide-in-from-bottom-3 ${variantStyle} soc-toast-item`}
            >
              <IconComp className={`w-4 h-4 shrink-0 mt-0.5 ${iconColor}`} />
              <div className="flex-1 min-w-0">
                {t.title && (
                  <h4 className="text-xs font-semibold leading-snug">
                    {t.title}
                  </h4>
                )}
                {t.message && (
                  <p className="text-[11px] text-[#94A3B8] soc-toast-msg mt-0.5 leading-relaxed">
                    {t.message}
                  </p>
                )}
              </div>
              <button
                type="button"
                onClick={() => dismissToast(t.id)}
                aria-label="Dismiss notification"
                className="p-1 rounded-md text-[#94A3B8] hover:text-[#F1F5F9] transition-colors cursor-pointer shrink-0"
              >
                <X className="w-3.5 h-3.5" />
              </button>
            </div>
          );
        })}
      </div>
    </ToastContext.Provider>
  );
}

export function useToast() {
  const context = useContext(ToastContext);
  if (!context) {
    return {
      showToast: () => {},
      dismissToast: () => {},
    };
  }
  return context;
}

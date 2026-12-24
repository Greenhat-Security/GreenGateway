import { useCallback, useEffect, useRef } from 'react';

const QUESTION = 'Leave this page? What you typed has not been saved.';

/**
 * Asks before a link, a reload or a closed tab discards a half-filled form.
 * The browser's Back button is not covered: the router offers no way to hold it.
 */
export function useUnsavedChanges() {
  const dirty = useRef(false);

  useEffect(() => {
    const onClick = (event: MouseEvent) => {
      // A modified click opens elsewhere and leaves this page as it is.
      if (!dirty.current || event.button !== 0 || event.metaKey || event.ctrlKey || event.shiftKey || event.altKey) return;
      const link = event.target instanceof Element ? event.target.closest('a[href]') : null;
      if (!link || link.getAttribute('target') === '_blank' || link.getAttribute('href')?.startsWith('#')) return;
      if (!window.confirm(QUESTION)) {
        event.preventDefault();
        event.stopPropagation();
      }
    };
    const onBeforeUnload = (event: BeforeUnloadEvent) => {
      if (dirty.current) event.preventDefault();
    };
    document.addEventListener('click', onClick, true);
    window.addEventListener('beforeunload', onBeforeUnload);
    return () => {
      document.removeEventListener('click', onClick, true);
      window.removeEventListener('beforeunload', onBeforeUnload);
    };
  }, []);

  return {
    markChanged: useCallback(() => { dirty.current = true; }, []),
    markSaved: useCallback(() => { dirty.current = false; }, []),
  };
}

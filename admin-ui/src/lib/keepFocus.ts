import { useEffect, type RefObject } from 'react';

const CONTROL =
  'a[href], button:not(:disabled), input:not(:disabled), select:not(:disabled), textarea:not(:disabled)';

/** The control that took over this one's name when its whole row or table was redrawn. */
function sameName(content: HTMLElement, lost: Element): Element | null {
  const name = lost.getAttribute('aria-label');
  if (name === null) return null;
  return [...content.querySelectorAll(CONTROL)].find(
    (control) => control.getAttribute('aria-label') === name,
  ) ?? null;
}

/**
 * Keeps the keyboard's place when a control disables or replaces itself. A
 * button that is disabled while its request runs loses focus, and the browser
 * does not give it back; neither does it move focus from a Delete button to
 * the confirmation that takes its place.
 */
export function useKeepFocus(root: RefObject<HTMLElement | null>) {
  useEffect(() => {
    const content = root.current;
    if (!content) return;
    let last: Element | null = null;
    let parent: Element | null = null;

    const remember = (event: FocusEvent) => {
      last = event.target instanceof Element ? event.target : null;
      parent = last?.parentElement ?? null;
    };
    // Focus that leaves by hand is not lost.
    const forget = () => {
      last = null;
      parent = null;
    };
    const restore = () => {
      if (last === null || document.activeElement !== document.body) return;
      const target = last.isConnected
        ? last
        : parent?.isConnected
          ? parent.querySelector(CONTROL)
          : sameName(content, last);
      if (target instanceof HTMLElement && !target.matches(':disabled')) {
        target.focus({ preventScroll: true });
      }
    };

    const observer = new MutationObserver(restore);
    observer.observe(content, {
      subtree: true,
      childList: true,
      attributes: true,
      attributeFilter: ['disabled'],
    });
    const onFocusIn = (event: FocusEvent) => {
      if (event.target instanceof Node && content.contains(event.target)) remember(event);
      else forget();
    };
    // A press on a control focuses it afterwards, which remembers it again.
    document.addEventListener('focusin', onFocusIn);
    document.addEventListener('pointerdown', forget);
    return () => {
      observer.disconnect();
      document.removeEventListener('focusin', onFocusIn);
      document.removeEventListener('pointerdown', forget);
    };
  }, [root]);
}

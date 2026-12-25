// Screens have no Refresh button: they reload when a person comes back to the window or tab, at most every 30 seconds.
// No polling: background requests would keep an idle Backoffice session alive (PCI DSS 8.2.8); coming back is a person's action.
import { onBeforeUnmount, onMounted } from "vue";

export function useRefreshOnReturn(load: () => unknown, minGapMs = 30_000) {
  let last = Date.now();
  let busy = false;

  async function onReturn() {
    if (document.visibilityState !== "visible" || busy || Date.now() - last < minGapMs) return;
    busy = true;
    try {
      await load();
    } finally {
      busy = false;
      last = Date.now();
    }
  }

  onMounted(() => {
    window.addEventListener("focus", onReturn);
    document.addEventListener("visibilitychange", onReturn);
  });
  onBeforeUnmount(() => {
    window.removeEventListener("focus", onReturn);
    document.removeEventListener("visibilitychange", onReturn);
  });
}

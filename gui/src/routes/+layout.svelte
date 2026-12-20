<script lang="ts">
  import "../app.css";
  import { onMount } from "svelte";

  let { children } = $props();

  type Insets = { top?: number; right?: number; bottom?: number; left?: number };

  function applySafeInsets() {
    const bridge = (window as unknown as {
      sliceAndroid?: { getSafeInsets?: () => string };
    }).sliceAndroid;
    if (!bridge || typeof bridge.getSafeInsets !== "function") return;
    try {
      const insets = JSON.parse(bridge.getSafeInsets()) as Insets;
      const style = document.documentElement.style;
      style.setProperty("--safe-top", `${Number(insets.top) || 0}px`);
      style.setProperty("--safe-right", `${Number(insets.right) || 0}px`);
      style.setProperty("--safe-bottom", `${Number(insets.bottom) || 0}px`);
      style.setProperty("--safe-left", `${Number(insets.left) || 0}px`);
    } catch {
      // Ignore malformed bridge output.
    }
  }

  onMount(() => {
    applySafeInsets();
    window.addEventListener("resize", applySafeInsets);
    window.visualViewport?.addEventListener("resize", applySafeInsets);
    return () => {
      window.removeEventListener("resize", applySafeInsets);
      window.visualViewport?.removeEventListener("resize", applySafeInsets);
    };
  });
</script>

{@render children()}

<script lang="ts">
  import { onMount } from 'svelte';
  import { api } from '../api';
  import { ui, helpClosed, closeHelp } from '../state.svelte';

  let { go }: { go?: (page: string) => void } = $props();
  const id = 'shared-app-dns';
  let visible = $state(false);

  onMount(() => {
    if (helpClosed(id)) return;
    api.DNS().then(({ config, error }) => {
      visible = !error && config.byRules && config.sharedAppDNS;
    }).catch(() => {});
  });

  function dismiss() {
    visible = false;
    closeHelp(id);
  }
</script>

{#if visible}
  <div class="note warn row" role="status">
    <div class="grow">
      <b>Включён общий DNS через VPN</b>
      <div>Даже если VPN нужен только браузеру, система может отправлять через него DNS-запросы других программ.
        При сбое туннеля сайты в этих программах тоже могут перестать открываться.</div>
      {#if !go}<div class="small">Изменить можно в «Настройки» → «DNS» в режиме «Для опытных».</div>{/if}
    </div>
    {#if go}
      <button onclick={() => { ui.scrollTo = 'dns'; go?.('settings'); }}>Настройки DNS</button>
    {/if}
    <button onclick={dismiss}>Понятно</button>
  </div>
{/if}

<script setup lang="ts">
import ResultView from "~/components/result-view.vue";
import {initializeLowerApiBrowser} from "~/lower-api-browser-nuxt";
import {Sniffer} from "../../../shared-js/sniffer";
import type {LowerApi} from "../../../shared-js/lower-api";
import {generateDefaultConfig} from "../../../shared-js/sniff-config";
const resultViewRef = useTemplateRef('res-view');

const route = useRoute();
const targetRef = ref<string>('');

const btnSearch = useTemplateRef('search');
const btnRecursiveSearch = useTemplateRef('search-recursive');

const extractTarget = (target: string|undefined) => {
  if (target !== undefined) return target;

  return targetRef.value;
}

const lowerApi = ref<LowerApi|undefined>(undefined);
const sniff = ref<Sniffer|undefined>(undefined);

const cancelToken = ref<AbortController>(new AbortController());

onBeforeMount(() => {
  // Make stop button disable
  cancelToken.value.abort();

  const hashValue = route.hash;
  console.log(`hashValue: ${hashValue}`);
  if (typeof hashValue === 'string' && hashValue.length > 1) {
    targetRef.value = hashValue.slice(1);
    console.log('Extracted target:', targetRef.value);
  }
});

onMounted(() => {
  console.log(resultViewRef?.value?.logElement);
  lowerApi.value = initializeLowerApiBrowser({
    stdoutDom: resultViewRef?.value?.logElement ?? undefined, // ToDo: Add alerting when this become undefined.
    stderrDom: resultViewRef?.value?.logElement ?? undefined,
    dnsOverHttpEndpoint: 'https://cloudflare-dns.com/dns-query',
    progressDom: resultViewRef?.value?.progressElement ?? undefined,
  });
  const snifferDefaultConfig = generateDefaultConfig();
  sniff.value = new Sniffer(lowerApi.value, snifferDefaultConfig);
})

const doSearch = async function (target?: string|undefined) {
  target = extractTarget(target);
  cancelToken.value = new AbortController();

  if (btnSearch.value) btnSearch.value.disabled = true;
  if (btnRecursiveSearch.value) btnRecursiveSearch.value.disabled = true;

  try {
    if (resultViewRef.value) {
      resultViewRef.value.clearResults();
    }

    resultViewRef?.value?.putStartedText();
    await sniff.value?.doSearchOneShot(target, cancelToken.value);
  }
  finally {
    if (btnSearch.value) btnSearch.value.disabled = false;
    if (btnRecursiveSearch.value) btnRecursiveSearch.value.disabled = false;
    // Make stop button disable
    cancelToken.value.abort();

    sniff?.value?.println();
    sniff?.value?.println('Ended');
  }
}
const doSearchRecursive = async function (target?: string|undefined) {
  target = extractTarget(target);
  cancelToken.value = new AbortController();

  if (btnSearch.value) btnSearch.value.disabled = true;
  if (btnRecursiveSearch.value) btnRecursiveSearch.value.disabled = true;

  try {
    if (resultViewRef.value) {
      resultViewRef.value.clearResults();
    }

    resultViewRef?.value?.putStartedText();
    await sniff.value?.doRecursiveSearch(target, cancelToken.value);
  }
  finally {
    if (btnSearch.value) btnSearch.value.disabled = false;
    if (btnRecursiveSearch.value) btnRecursiveSearch.value.disabled = false;
    // Make stop button disable
    cancelToken.value.abort();

    sniff?.value?.println();
    sniff?.value?.println('Ended');
  }

  alert(`Recursive search for ${target} has finished.`);
}
</script>

<template>
  <h1>Domain/IP info</h1>
  <form v-on:submit.prevent>
    <div>
      <label for="domain">Domain/IP</label>
    </div>
    <div>
      <input type="text" id="domain" v-model="targetRef" />
    </div>
    <div>
      <button type="submit" id="search" ref="search" v-on:click.prevent="doSearch();">Search</button>
      <button type="button" id="search-recursive" ref="search-recursive" v-on:click.prevent="doSearchRecursive();">Search Recursive</button>
    </div>
    <div>
      <button type="button" id="stop" ref="stop" v-on:click.prevent="cancelToken.abort();" :disabled="cancelToken.signal.aborted">Stop</button>
    </div>
  </form>
  <div>
    Examples:
    <ul>
      <li><a href="javascript:void(0)" v-on:click="doSearch('google.com')">google.com</a></li>
      <li><a href="javascript:void(0)" v-on:click="doSearch('1.1.1.1')">1.1.1.1</a></li>
    </ul>
  </div>
  <result-view ref="res-view" />
</template>

<style scoped>

</style>
<script setup lang="ts">
const logElement = useTemplateRef('log-res');
const progressElement = useTemplateRef('progress-elem');

const clearResults = () => {
  if (logElement.value) logElement.value.innerText = '';
}

const putStartedText = () => {
  if (logElement.value) logElement.value.innerText = "Started\n\n";
  console.debug('Write started text to log');
}

defineExpose({
  logElement,
  progressElement,
  clearResults,
  putStartedText,
});
</script>

<template>
  <section>
    <h2>Result</h2>
    <pre><code id="res" ref="log-res"></code></pre>
    <progress max="100" ref="progress-elem" style="display: none;"></progress>
  </section>
</template>

<style>
.stderr {
  /* This will used by LowerApi for error logging.
   */
  color: red;
}
</style>
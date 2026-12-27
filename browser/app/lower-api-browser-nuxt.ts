import { type LowerApi, type TextOutputStream } from '../../shared-js/lower-api';
import {dnsOverHttpsQuery} from "../../shared-js/api/dns-over-https";

class LowerApiBrowserConfig {
  stdoutDom: HTMLElement | undefined;
  stderrDom: HTMLElement | undefined;
  progressDom: HTMLProgressElement | undefined;
  dnsOverHttpEndpoint: string | undefined;
}

const initializeLowerApiBrowser: (config: LowerApiBrowserConfig) => LowerApi = (config) => {
  const digFetch = async (type: string, name: string) => {
    return await dnsOverHttpsQuery(config.dnsOverHttpEndpoint ?? '', type, name);
  }

  const textOutputStreamStdOutPrint = (value: string) => {
    if (config.stdoutDom === undefined) {
      console.error('[Sniff][LocalApi] stdoutDom is undefined');
      console.info('[Sniff][LocalApi][stdout]', value);
      return;
    }
    let newSpan = document.createElement('span');
    newSpan.innerText = value;
    config.stdoutDom?.appendChild(newSpan);
  };

  const textOutputStreamStdOutPrintIp = (value: string) => {
    if (config.stdoutDom === undefined) {
      console.error('[Sniff][LocalApi] stdoutDom is undefined');
      console.info('[Sniff][LocalApi][stdout]', value);
      return;
    }
    let newSpan = document.createElement('a');
    newSpan.href = `domain-ip#${value}`;
    newSpan.target = '_blank';
    newSpan.innerText = value;
    newSpan.classList.add('ip');
    config.stdoutDom?.appendChild(newSpan);
  };

  const textOutputStreamStdOutPrintDomain = (value: string) => {
    if (config.stdoutDom === undefined) {
      console.error('[Sniff][LocalApi] stdoutDom is undefined');
      console.info('[Sniff][LocalApi][stdout]', value);
      return;
    }
    let newSpan = document.createElement('a');
    newSpan.href = `domain-ip#${value}`;
    newSpan.target = '_blank';
    newSpan.innerText = value;
    newSpan.classList.add('domain');
    config.stdoutDom?.appendChild(newSpan);
  };

  const textOutputStreamStdErrPrint = (value: string) => {
    if (config.stderrDom === undefined) {
      console.error('[Sniff][LowerApi] stderrDom is undefined');
      console.error('[Sniff][LowerApi][stderr]', value);
      return;
    }
    let newSpan = document.createElement('span');
    newSpan.innerText = value;
    newSpan.classList.add('stderr')
    config.stderrDom?.appendChild(newSpan);
  };

  class BrowserStdOut implements TextOutputStream {
    print = (value: string) => textOutputStreamStdOutPrint(value);
    println = (value?: string) => textOutputStreamStdOutPrint((value ?? '') + '\n');
    print_ip = (value: string) => textOutputStreamStdOutPrintIp(value);
    print_domain = (value: string) => textOutputStreamStdOutPrintDomain(value);
  }

  class BrowserStdErr implements TextOutputStream {
    print = (value: string) => textOutputStreamStdErrPrint(value);
    println = (value?: string) => textOutputStreamStdErrPrint((value ?? '') + '\n');
  }

  const setProgress = (progress: null|number|true, type: null|'default'|'warning'|'error' = 'default') => {
    if (config.progressDom === undefined) {
      console.error('[Sniff][LowerApi] progressDom is undefined');
      console.info('[Sniff][LowerApi][progress]', progress, ' type:', type);
      return;
    }
    if (progress === true) {
      config.progressDom.removeAttribute('value');
      config.progressDom.style.display = 'block';
    } else if (progress !== null) {
      config.progressDom.value = progress;
      config.progressDom.style.display = 'block';
      switch (type) {
        case null:
        case 'default':
          config.progressDom.classList.remove('warning');
          config.progressDom.classList.remove('error');
          break;
        case 'warning':
          config.progressDom.classList.add('warning');
          config.progressDom.classList.remove('error');
          break;
        case 'error':
          config.progressDom.classList.remove('warning');
          config.progressDom.classList.add('error');
          break;
      }
    } else /* if (progress === null) */ {
      config.progressDom.removeAttribute('value');
      config.progressDom.classList.remove('warning');
      config.progressDom.classList.remove('error');
      config.progressDom.style.display = 'none';
    }
  };

  class LowerApiBrowser implements LowerApi {
    dig = digFetch;
    stdout = new BrowserStdOut();
    stderr = new BrowserStdErr();
    setProgress = setProgress;
  }

  return new LowerApiBrowser();
};

export {
  initializeLowerApiBrowser,
  LowerApiBrowserConfig,
}
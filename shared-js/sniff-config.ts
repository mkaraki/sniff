interface SniffConfig {
  sleepBeforeApiCall: number;
  dnsEnabled: boolean;
  dnsPtrEnabled: boolean;
  dnsAggressive: boolean;
  dnsAggressiveDoDmarc: boolean;
  dnsAggressiveDoDkimSelector: boolean;
  dnsAggressiveDoMtaSts: boolean;
  dnsAggressiveDoSmtpTlsReporting: boolean;
  dnsAggressiveDoAutoDiscover: boolean;
  dnsAggressiveDoMsIntune: boolean;
  dnsAggressiveDoAcmeChallenge: boolean;
  dnsAggressiveDoGameServerSrv: boolean;
  rdapEnabled: boolean;
  ctEnabled: boolean;
}

const generateDefaultConfig = (): SniffConfig => {
  return {
    sleepBeforeApiCall: 5000,
    dnsEnabled: true,
    dnsPtrEnabled: true,
    dnsAggressive: false,
    dnsAggressiveDoDmarc: true,
    dnsAggressiveDoDkimSelector: false,
    dnsAggressiveDoMtaSts: false,
    dnsAggressiveDoSmtpTlsReporting: false,
    dnsAggressiveDoAutoDiscover: true,
    dnsAggressiveDoMsIntune: false,
    dnsAggressiveDoAcmeChallenge: false,
    dnsAggressiveDoGameServerSrv: false,
    rdapEnabled: true,
    ctEnabled: true,
  }
}

export {
  type SniffConfig,
  generateDefaultConfig,
}
import {DigAnswerEntry, type LowerApi} from './lower-api';
import {getPtrAcceptableAddress, isDomain, isIp} from "./validator.ts";
import {normalizeDomain} from "./normalize.ts";
import {ALL_DIG_TYPES_STRING, DNS_RECORD_TYPE_STRING_LOOKUP_TABLE} from "./dns.ts";
// @ts-ignore
import psl from 'psl';
// @ts-ignore
import spf from 'spf-parse';
import {dnsIgnore, revDnsIgnore, spfIncludeIgnore} from "./vendor-ignore.ts";
import {recursiveRdap} from "./sniffers/rdap.ts";
import {queryCtData} from "./sniffers/ct.ts";
import type {SniffConfig} from "./sniff-config.ts";
import {sleep} from "./utils.ts";

class ContinuousSearchResult {
  nextSearch: Array<string> = [];
  doneProcess: Array<string> = [];
  shouldNotRecursive: Array<string> = [];
  dumps: {[name: string] : string} = {};
}

class Sniffer {
  lowerApi: LowerApi;
  config: SniffConfig;

  constructor(lowerApi: LowerApi, config: SniffConfig) {
    this.lowerApi = lowerApi;
    this.config = config;
  }

  public println = (value?: string) => {
    this.lowerApi.stdout.println(value);
  }
  public print = (value: string) => {
    this.lowerApi.stdout.print(value);
  }
  public printIp = (value: string) => {
    this.lowerApi.stdout.print_ip(value);
  }
  public printDomain = (value: string) => {
    this.lowerApi.stdout.print_domain(value);
  }
  public eprintln = (value?: string) => {
    this.lowerApi.stderr.println(value);
  }
  public eprint = (value: string) => {
    this.lowerApi.stderr.print(value);
  }

  private _trimDoubleQuote = (v: string | null | undefined) => {
    if (v === null || v === undefined) return '';

    if (v.startsWith('"')) v = v.substring(1, v.length - 1);
    if (v.endsWith('"')) v = v.substring(0, v.length - 2);

    return v;
  }

  private _calcProgress(value: number, max: number) {
    return Math.floor((value / max) * 100);
  }

  private _ipSearch = async (target: string, abortController: AbortController) => {
    const csRes = new ContinuousSearchResult();
    if (abortController.signal.aborted) return csRes;

    if (this.config.rdapEnabled) {
      await sleep(this.config.sleepBeforeApiCall);
      const rdapInterests = await recursiveRdap(this, 'ip', target);
      rdapInterests.forEach(i => {
        if (isDomain(i)) {
          const norm = normalizeDomain(i);
          if (!revDnsIgnore(norm))
            csRes.nextSearch.push(norm);
        } else if (isIp(i)) {
          csRes.nextSearch.push(i);
        }
      });
    }

    if (abortController.signal.aborted) return csRes;

    if (this.config.dnsEnabled && this.config.dnsPtrEnabled) {
      await (async () => {
        const ptrAddr = getPtrAcceptableAddress(target);
        if (ptrAddr === null) {
          this.eprintln(`! Can't get PTR address for ${target}`);
          return;
        }
        this.println(`# dig PTR ${ptrAddr} # <- PTR of ${target}`);

        await sleep(this.config.sleepBeforeApiCall);
        const ptrResult = await this.lowerApi.dig('PTR', ptrAddr);
        if (ptrResult.status !== 0) {
          this.eprintln(`! PTR query failed: ${ptrResult.status}`);
          return;
        } else if (ptrResult.entries.length === 0) {
          this.println(`! No PTR record found`);
          return;
        }

        ptrResult.entries.forEach(v => {
          this.print(`- `);
          if (isDomain(v.data)) {
            this.printDomain(v.data as string);

            const norm = normalizeDomain(v.data as string);
            if (!revDnsIgnore(norm))
              csRes.nextSearch.push(norm);
          } else {
            this.print(v.data as string);
          }
          this.println();
        })
        this.println('EOS');
      })();

      this.println();
      csRes.doneProcess.push('ptr');
    }

    return csRes;
  }

  private _digAll = async (fqdn: string, abortController: AbortController) => {
    if (abortController.signal.aborted) return [];

    let ret: Array<DigAnswerEntry> = [];
    let res = await Promise.all(ALL_DIG_TYPES_STRING.map(async t => {
      if (abortController.signal.aborted) return undefined;
      await sleep(this.config.sleepBeforeApiCall);
      return await this.lowerApi.dig(t, fqdn)
    }));

    res.forEach(v => {
      if (v === undefined || v.status !== 0 || v.entries.length === 0) return;

      v.entries.forEach(i => {
        ret.push(i);
      })
    })

    return ret;
  }

  private _processDnsAnswerEntries = (digRes: DigAnswerEntry[], csRes: ContinuousSearchResult) => {
    digRes.forEach(v => {
      v.type = v.type as number;
      v.data = v.data as string;
      this.print(`- ${DNS_RECORD_TYPE_STRING_LOOKUP_TABLE[v.type] ?? v.type} `);

      if ([1, 2, 5, 28].includes(v.type)) {
        // On A, NS, CNAME, AAAA
        if (isDomain(v.data)) {
          this.printDomain(v.data);

          const norm = normalizeDomain(v.data as string);
          if (!dnsIgnore(norm))
            csRes.nextSearch.push(norm);
        } else if (isIp(v.data)) {
          this.printIp(v.data);

          csRes.nextSearch.push(v.data);
        }
      } else if (v.type === 15) {
        // On MX
        const parsed = v['data'].split(' ') as [string, string];
        this.print(`${parsed[0]} `);

        if (isDomain(parsed[1])) {
          this.printDomain(parsed[1]);

          const norm = normalizeDomain(parsed[1]);
          if (!dnsIgnore(norm))
            csRes.nextSearch.push(norm);
        } else {
          this.print(parsed[1]);
        }
      } else if (v.type === 16) {
        // On TXT
        this.print(v.data);

        const txt = v.data;
        const noTrim = this._trimDoubleQuote(txt);
        const txtLow = txt.toLowerCase();

        if (txtLow.includes('v=spf1')) {
          const spfRecord: any = spf(noTrim);
          spfRecord.mechanisms.forEach((v: { [x: string]: string; }) => {
            this.println();

            this.print(` - ${v['prefix']} ${v['type']} ${v['value'] ?? ''}`)

            if (v['type'] === 'include') {
              v['value'] = v['value'] as string;
              if (!spfIncludeIgnore(v['value']))
                csRes.nextSearch.push(v['value']);
            } else if (v['type'] === 'ip4' || v['type'] === 'ip6') {
              if (v['value'] !== undefined) {
                const firstAddr = v['value'].split('/')[0];
                if (isIp(firstAddr)) {
                  csRes.nextSearch.push(firstAddr as string);
                }
              }
            } else if (v['type'] === 'a' || v['type'] === 'mx') {
              if (v['value'] !== undefined && isDomain(v['value'])) {
                if (!dnsIgnore(v['value']))
                  csRes.nextSearch.push(normalizeDomain(v['value']));
              }
            }
          })
        }
      } else {
        this.print(v.data);
      }

      this.println();
    })
  };


  private _domainSearch = async (target: string, abortController: AbortController) => {
    const csRes = new ContinuousSearchResult();

    // PSL and RDAP
    if (abortController.signal.aborted) return csRes;
    await (async () => {
      const pslParsed = psl.parse(target);

      // ToDo: Add all parent subdomains

      if (pslParsed.domain === target) {
        // If this is not a subdomain.
        // ToDo: This also contains rental server system (*.sakura.ne.jp). Remove those to avoid RDAP fail.

        if (this.config.rdapEnabled) {
          if (abortController.signal.aborted) return csRes;
          await sleep(this.config.sleepBeforeApiCall);
          const rdapInterests = await recursiveRdap(this, 'domain', target);
          rdapInterests.forEach(i => {
            if (isDomain(i)) {
              const norm = normalizeDomain(i);
              if (!dnsIgnore(norm))
                csRes.nextSearch.push(norm);
            } else if (isIp(i)) {
              csRes.nextSearch.push(i);
            }
          });
        }

        // Perform CT scan
        if (this.config.ctEnabled) {
          if (abortController.signal.aborted) return csRes;
          await sleep(this.config.sleepBeforeApiCall);
          const ctResult = await queryCtData(this, target);
          ctResult.forEach(i => {
            if (isDomain(i)) {
              const norm = normalizeDomain(i);
              if (!dnsIgnore(norm))
                csRes.nextSearch.push(norm);
            } else if (isIp(i)) {
              csRes.nextSearch.push(i);
            }
          });
        }

        //this.println();
        return;
      }

      // if (pslParsed !== target)
      csRes.nextSearch.push(pslParsed.domain);
    })();

    if (this.config.dnsEnabled) {
      if (abortController.signal.aborted) return csRes;
      await (async () => {
        this.println(`# dig ANY ${target} (ANY-ish query)`)
        const digRes = await this._digAll(target, abortController);
        this._processDnsAnswerEntries(digRes, csRes);
        this.println('EOS');
      })();
      this.println();

      if (this.config.dnsAggressive) {
        const waitPrintAndQuery = async (queryFqdn: string, queryType: string) => {
          await sleep(this.config.sleepBeforeApiCall);
          this.println(`# dig ${queryType} ${queryFqdn}`);
          if (abortController.signal.aborted) return csRes;
          const digRes = await this.lowerApi.dig(queryType, queryFqdn);
          if (digRes.status === 0 && digRes.entries.length > 0) {
            this._processDnsAnswerEntries(digRes.entries, csRes);
          }
          this.println('EOS');
          this.println();

          csRes.shouldNotRecursive.push(target);
        };

        // ToDo: Add dmarc report parser
        if (this.config.dnsAggressiveDoDmarc) {
          if (abortController.signal.aborted) return csRes;
          await waitPrintAndQuery("TXT", `_dmarc.${target}`);
        }

        // List up well-known DKIM selectors
        // Ref: https://www.suped.com/learn/dkim/a-list-of-the-most-common-dkim-selectors-and-how-to-use-them
        // Ref: https://labee.dev/jp/posts/dkim-selector-discovery
        if (this.config.dnsAggressiveDoDkimSelector) {
          for (const s of [
            'selector1', 'selector2', // Microsoft Exchange Online
            'google', // Google
            'default',
            'dkim',
            'k1',
            's1', 's2', // SendGrid
            'mte1', 'mte2', // Mailchimp / Mandrill
            'pdk1', 'pdk2', // Mailgun
            'mesmtp', // Fastmail
            'mandrill', // Mandrill
            'smtpapi', // SendGrid
            'zoho', // Zoho
            'x', // Unknown
            'cf2024-1', // Cloudflare
          ]) {
            if (abortController.signal.aborted) return csRes;
            await waitPrintAndQuery("TXT", `${s}._domainkey.${target}`);
          }
        }

        // MTA-STS
        // ToDo: Add MTA-STS parser
        if (this.config.dnsAggressiveDoMtaSts)
        {
          if (abortController.signal.aborted) return csRes;
          await waitPrintAndQuery("TXT", `_mta-sts.${target}`);
        }

        // SMTP TLS Reporting
        // ToDo: Add TLSRPT parser
        if (this.config.dnsAggressiveDoSmtpTlsReporting)
        {
          if (abortController.signal.aborted) return csRes;
          await waitPrintAndQuery("TXT", `_smtp._tls.${target}`);
        }

        // Exchange/Thunderbird auto discover
        if (this.config.dnsAggressiveDoAutoDiscover)
        {
          if (abortController.signal.aborted) return csRes;
          await waitPrintAndQuery("A", `autodiscover.${target}`);
          await waitPrintAndQuery("AAAA", `autodiscover.${target}`);
          await waitPrintAndQuery("SRV", `_autodiscover._tcp.${target}`);
        }

        // MS Intune related
        if (this.config.dnsAggressiveDoMsIntune) {
          if (abortController.signal.aborted) return csRes;
          await waitPrintAndQuery("CNAME", `enterpriseenrollment.${target}`);
          await waitPrintAndQuery("CNAME", `enterpriseregistration.${target}`);
        }

        // ACME challenge
        if (this.config.dnsAggressiveDoAcmeChallenge)
        {
          if (abortController.signal.aborted) return csRes;
          await waitPrintAndQuery("TXT", `_acme-challenge.${target}`);
        }

        // Game server SRVs
        if (this.config.dnsAggressiveDoGameServerSrv)
        {
          if (abortController.signal.aborted) return csRes;
          await waitPrintAndQuery("SRV", `_minecraft._tcp.${target}`);
        }
      }
    }

    return csRes;
  }

  private _doSearchOneShotInternal = async (target: string, abortController: AbortController) => {
    if (isIp(target)) {
      return await this._ipSearch(target, abortController);
    } else if (isDomain(target)) {
      return await this._domainSearch(target, abortController);
    } else {
      return false;
    }
  }

  doSearchOneShot = async (target: string, abortController: AbortController) => {
    const res = await this._doSearchOneShotInternal(target, abortController);
    if (res === false) {
      this.eprintln(`! Not supported target type`);
      return;
    }

    res.nextSearch = [...new Set(res.nextSearch)];

    this.println('# ===================================');
    this.println('# Interests');
    this.println('# ===================================');
    res.nextSearch.forEach(v => {
      if (isIp(v)) {
        this.print('- ');
        this.printIp(v);
        this.println();
      } else if (isDomain(v)) {
        this.print('- ');
        this.printDomain(v);
        this.println();
      } else {
        this.println(`- ${v}`);
      }
    });
    this.println('EOS');
    this.println();

    this.println('# ===================================');
    this.println('# Should not recursive(s)');
    this.println('# ===================================');
    res.shouldNotRecursive.forEach(v => {
      this.println(`- ${v}`);
    });
    this.println('EOS');
    this.println();

    return res;
  }

  doRecursiveSearch = async (target: string, abortController: AbortController) => {
    let csState = new ContinuousSearchResult();
    csState.nextSearch.push(target);
    let scanned: Array<string> = [];
    let shouldNotRecursive: Array<string> = [];

    for (let i = 0; i < csState.nextSearch.length; i++) {
      this.lowerApi.setProgress(this._calcProgress(i, csState.nextSearch.length), 'default');

      const scanItem = csState.nextSearch[i] as string;

      if (abortController.signal.aborted) {
        this.eprintln(`! Search aborted`);
        break;
      }

      this.println(`% target: ${scanItem} (${i + 1}/${csState.nextSearch.length})`);
      this.println();

      const res = await this._doSearchOneShotInternal(scanItem, abortController);
      if (res === false) {
        this.eprintln(`! Not supported target type`);
        this.println();
        scanned.push(scanItem);
        continue;
      }
      scanned.push(scanItem);

      res.nextSearch.forEach(v => {
        if (isDomain(v)) {
          let vn = normalizeDomain(v);
          if (!scanned.includes(vn) && !dnsIgnore(vn)) // ToDo: Check DNS ignore list
            csState.nextSearch.push(vn);
        } else if (isIp(v)) {
          if (!scanned.includes(v))
            csState.nextSearch.push(v);
        }
      })

      res.shouldNotRecursive.forEach(v => {
        if (!shouldNotRecursive.includes(v))
          shouldNotRecursive.push(v);
      });

      csState.dumps = Object.assign(csState.dumps, res.dumps);

      // This might not need. But for more secure result, we add this.
      csState.nextSearch = [... new Set(csState.nextSearch)];
    }

    this.lowerApi.setProgress(100, 'default');

    scanned = [...new Set(scanned)];

    this.println('# ===================================');
    this.println('# Scanned items');
    this.println('# ===================================');
    scanned.forEach(v => {
      this.println(`- ${v}`);
    });
    this.println('EOS');
    this.println();

    this.println('# ===================================');
    this.println('# Should not recursive(s)');
    this.println('# ===================================');
    shouldNotRecursive.forEach(v => {
      this.println(`- ${v}`);
    });
    this.println('EOS');
    this.println();

    return csState;
  }

  /*extractEmlInterest = async (emlString: string) => {
    const mailObj = await simpleParser(emlString, {
      'skipHtmlToText': true,
      'maxHtmlLengthToParse': 1,
      'skipImageLinks': true,
      'skipTextToHtml': true,
      'skipTextLinks': true,
    });
  }*/
}

export {
  Sniffer,
}
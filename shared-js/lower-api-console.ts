import { type LowerApi, type TextOutputStream } from './lower-api.ts';
import {dnsOverHttpsQuery} from "./api/dns-over-https.ts";

const initializeLowerApiConsole = () => {
    const digFetch = async (type: string, name: string) => {
        return await dnsOverHttpsQuery('https://cloudflare-dns.com/dns-query', type, name);
    }

    const textOutputStreamStdOutPrint = (value: string) => {
        process.stdout.write(value);
    };

    const textOutputStreamStdErrPrint = (value: string) => {
        process.stderr.write(value);
    };

    class StdOut implements TextOutputStream {
        print = (value: string) => textOutputStreamStdOutPrint(value);
        println = (value?: string) => textOutputStreamStdOutPrint((value ?? '') + '\n');
        print_ip = (value: string) => textOutputStreamStdOutPrint(value);
        print_domain = (value: string) => textOutputStreamStdOutPrint(value);
    }

    class StdErr implements TextOutputStream {
        print = (value: string) => textOutputStreamStdErrPrint(value);
        println = (value?: string) => textOutputStreamStdErrPrint((value ?? '') + '\n');
    }

    class LowerApiConsole implements LowerApi {
        dig = digFetch;
        stdout = new StdOut();
        stderr = new StdErr();
        setProgress = (progress: null|number|true, type: null|'default'|'warning'|'error' = 'default') => {
            if (progress === null) {
                process.stdout.write('\x1b]9;4;0;0\x07');
            } else if (progress === true) {
                process.stdout.write('\x1b]9;4;3;0\x07');
            } else {
                let typeNo = 1;
                switch (type) {
                    case null:
                    case 'default':
                        typeNo = 1;
                        break;
                    case 'warning':
                        typeNo = 4;
                        break;
                    case 'error':
                        typeNo = 2;
                        break;
                }

                progress = Math.ceil(progress);
                if (progress < 0) progress = 0;
                else if (progress > 100) progress = 100;

                process.stdout.write(`\x1b]9;4;${typeNo};${progress}\x07`);
            }
        };
    }

    return new LowerApiConsole();
};

const initializeLowerApiConsoleForTest = () => {
    const digFetch = async (type: string, name: string) => {
        return await dnsOverHttpsQuery('https://cloudflare-dns.com/dns-query', type, name);
    }

    class OutputDevNull implements TextOutputStream {
        print = (value: string) => {};
        println = (value?: string) => { };
        print_ip = (value: string) => { };
        print_domain = (value: string) => { };
    }

    class LowerApiConsole implements LowerApi {
        dig = digFetch;
        stdout = new OutputDevNull();
        stderr = new OutputDevNull();
        setProgress = (progress: null|number|true, type: null|'default'|'warning'|'error' = 'default') => {};
    }

    return new LowerApiConsole();
};

export {
    initializeLowerApiConsole,
    initializeLowerApiConsoleForTest
}

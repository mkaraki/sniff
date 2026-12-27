class DigAnswerEntry {
  name: string | undefined;
  type: number | undefined;
  ttl: number | undefined;
  data: string | undefined;
}

class DigAnswer {
  status: number | undefined;
  entries: Array<DigAnswerEntry> = [];
}

interface TextOutputStream {
  print: (value: string) => void;
  println: (value?: string | undefined) => void;
}

interface StandardTextOutputStream extends TextOutputStream {
  print_ip: (value: string) => void;
  print_domain: (value: string) => void;
}

type SetProgressFn = (
  progress: null|number|true,
  type: null|'default'|'warning'|'error',
) => void;

interface LowerApi {
  dig: (type: string, name: string) => Promise<DigAnswer>;
  stdout: StandardTextOutputStream;
  stderr: TextOutputStream;
  setProgress: SetProgressFn;
}

export {
  DigAnswerEntry,
  DigAnswer,
};

export type {
  TextOutputStream,
  LowerApi,
};
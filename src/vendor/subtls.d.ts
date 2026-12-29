export declare class LazyReadFunctionReadQueue {
  constructor(readFn: () => Promise<Uint8Array | undefined>);
  read(bytes: number, readMode?: number): Promise<Uint8Array | undefined>;
}
export declare function startTls(
  host: string,
  rootCertsDatabase: unknown,
  networkRead: (bytes: number, readMode?: number) => Promise<Uint8Array | undefined>,
  networkWrite: (data: Uint8Array) => void,
  opts?: {
    useSNI?: boolean;
    clientCert?: { der: Uint8Array; scheme: number; sign: (data: Uint8Array) => Promise<Uint8Array> };
  },
): Promise<{
  read: () => Promise<Uint8Array | undefined>;
  write: (data: Uint8Array) => Promise<void>;
  userCert: Uint8Array;
}>;

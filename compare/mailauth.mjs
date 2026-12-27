// Reads one case per line and writes what the mailauth package finds, by the letter of the standards.
import { createInterface } from 'node:readline';
import { Resolver } from 'node:dns/promises';
import { createRequire } from 'node:module';

const { authenticate } = createRequire('/usr/local/lib/node_modules/')('mailauth');
const dns = new Resolver();
dns.setServers(['127.0.0.1']);

for await (const line of createInterface({ input: process.stdin })) {
  const { number, message, client, helo, sender } = JSON.parse(line);
  const { spf, dkim, arc, dmarc } = await authenticate(Buffer.from(message, 'base64'), {
    ip: client,
    helo,
    sender,
    mta: 'receiver.test',
    strict: true,
    disableBimi: true,
    resolver: (name, type) => dns.resolve(name, type),
  });
  console.log(
    JSON.stringify({
      number,
      spf: spf.status.result,
      dkim: dkim.results.filter((one) => one.status.result === 'pass').length,
      arc: arc.status.result,
      dmarc: dmarc ? dmarc.status.result : 'none',
      policy: dmarc?.policy ?? '',
      details: dkim.results.map((one) => `${one.status.result} ${one.status.comment ?? ''}`),
    }),
  );
}

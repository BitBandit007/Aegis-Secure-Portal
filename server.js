'use strict';
const config = require('./src/config');
const app = require('./src/app');

app.listen(config.port, (err) => {
  if (err) {
    console.error(err.code === 'EADDRINUSE'
      ? `\n  Port ${config.port} is already in use. Stop the other program or set PORT=<other port> (and APP_URL) in .env.\n`
      : err);
    process.exit(1);
  }
  console.log(`\n  ${config.appName} is running at ${config.appUrl}`);
  if (config.devMailbox) console.log(`  Dev mailbox (emails & SMS): ${config.appUrl}/dev/mailbox`);
  console.log('');
});

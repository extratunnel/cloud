# Tests

```sh
npm test                           # all of them
node --test test/redact.test.ts    # one file
```

`helpers.ts` runs the real Worker in Node with an in-memory SQLite database for D1 and an in-memory store for the Durable Object. `corpus.ts` is the detection tuning set; `holdout.ts` is kept out of tuning, so don't tune against it.

**All test data is synthetic.** People, companies, addresses and conversations are made up. Phone numbers use reserved fiction ranges where a country has one (North America 555-01xx, UK Ofcom drama ranges, Australian ACMA ranges); the detector tests also need numbers in the real format of countries without such a range, and those were made up to pass the format checks: they are not anyone's number. Card numbers are published test cards, and ids, keys and tokens are generated or invented. If you find something that looks like real personal data, please report it privately (see SECURITY.md).

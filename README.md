<p align="center">
  <img src="docs/img/banner.png" width="100%" alt="Ninsei Denylist, sanctioned addresses that Ninsei makers refuse">
</p>

<h1 align="center">Ninsei denylist</h1>

<p align="center">
  Ninsei makers refuse firm quotes for the EVM addresses in these three files.<br>
  A separate record tells you when all three lists were last checked against their sources.
</p>

<p align="center">
  <a href="https://github.com/Ninsei-Labs/denylist/actions/workflows/ci.yml?query=branch%3Amain"><img src="https://img.shields.io/github/actions/workflow/status/Ninsei-Labs/denylist/ci.yml?branch=main&amp;style=flat-square&amp;label=CI&amp;labelColor=2b2740&amp;logo=githubactions&amp;logoColor=white" alt="CI on main"></a>
  <a href="https://github.com/Ninsei-Labs/cli/blob/main/docs/guide.md#the-denylist"><img src="docs/img/badges/docs.svg" alt="Maker guide to the denylist"></a>
  <a href="https://x.com/ninsei_finance"><img src="docs/img/badges/x.svg" alt="Follow Ninsei on X"></a>
</p>

> [!WARNING]
> **Test network only**<br>
> Ninsei runs on a test network for now, but the addresses in these lists are real.

A sanctioned party can use a new address. A check cannot tell you where funds came from.

## Read the three files together

| File | Source |
| --- | --- |
| [ofac.txt](ofac.txt) | OFAC’s SDN list, across all currencies |
| [uk.txt](uk.txt) | UK Sanctions List |
| [eu.txt](eu.txt) | EU consolidated financial sanctions list |

Each header gives `name`, `url`, `published` and `addresses`. The count must match the list.
Addresses start with `0x` followed by 40 lower-case hex digits. They appear once each, in ascending order.
`#` starts a comment or a note. A fictional file could end like this.

`published: 2026-12-01`<br>`addresses: 1`<br>`0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa`

## Check your copy

`published` is the source file’s date. The [check record](https://raw.githubusercontent.com/Ninsei-Labs/denylist/status/checked) gives the date for the whole set.
From a checkout of `main`, hash the three files together in this order.

```sh
cat ofac.txt uk.txt eu.txt | sha256sum
```

Look for `checked YYYY-MM-DD <digest>`. While a change awaits review, the same line may also give `main YYYY-MM-DD <digest>`.
Use the date beside the matching digest. For example, `checked 2026-12-07 <digest>` could cover the file published on 1 December.
Only a check of all three sources can advance the date.
In Go, use [the denylist package](denylist.go) to read the files with `Read`, then check `Digest` against the result of `ParseChecked` with `Status.Vouches`.

Reject the whole update if a file is missing, empty or invalid, or neither digest matches.
Keep the last valid set with its original date and treat an old check as stale.
The [update workflow](.github/workflows/update.yml) checks weekly and after a list changes on `main`.

## Licence and attribution

The code uses the [MIT licence](LICENSE). The compilation uses [CC0 1.0](LICENSE-DATA). Keep these notices with the lists.

- **OFAC** · U.S. Department of the Treasury, Office of Foreign Assets Control, Specially Designated Nationals and Blocked Persons List. A work of the US government in the public domain.
- **UK** · UK Sanctions List, Foreign, Commonwealth and Development Office. Contains public sector information licensed under the [Open Government Licence v3.0](https://www.nationalarchives.gov.uk/doc/open-government-licence/version/3/).
- **EU** · European Commission, Consolidated list of persons, groups and entities subject to EU financial sanctions. Reused under the Commission’s reuse policy (Commission Decision 2011/833/EU), with the source acknowledged.

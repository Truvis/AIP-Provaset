# Decisions for the builders of design A

Where this page and `PLAN.md`, `BUILD.md` or a sample page differ, this page is right. Written on 1 January 2027.

## 1. There are five answers, not four

**Yes, Only if, Not checked, Protected, Not in use.** "Only if" came out of the study (`study-applies/applies-here.md`, sections 4 and 5) after the samples were drawn.

The first line that fits counts:

| | Answer |
| --- | --- |
| A condition is not there, and that is proven for this part | Protected (a setting stands in the way), or Not in use (nothing uses it) |
| A condition is not there, and nobody has proven that it protects | Only if |
| A condition could not be read, or only the version is known | Not checked |
| Somebody has to do something, for example open a strange file | Only if |
| Every condition is there | Yes |

- A thing with many CVEs gets the most urgent word: **Yes, Not checked, Only if, Protected, Not in use.**
- "Only if" needs an icon of its own (`a-if`), a colour that is none of the severities, and a place in `.split`, in the filter `?ans=`, in the search, on the page of a CVE, in the reports and in the API (`only_if`).
- Behind the word stands one short reason: "Only if: somebody unpacks a strange archive".
- The sample page of QEMU says "Yes, 3 of 54". That was wrong. It is "Only if, 1 of 54".

## 2. An answer never lowers a severity

`BUILD.md` section 3 lowers the severity by one step when every CVE is protected or not in use. **Left out**, with the small `i` that explained it.

- The severity of a CVE stays as it is rated, always.
- The severity of an entry is its worst CVE with the answer Yes, Only if or Not checked. When there is none, it is the worst of all its CVEs, without a deduction.
- An entry where every CVE is protected or not in use goes to the end of the list. It stays open, stays in the list, and stays in the numbers.
- Only a scan that reads the repaired version closes something.
- Order: what is late comes first, and inside of it severity, used in attacks, how many days late, answer. Then the rest: severity, used in attacks, answer (Yes, Not checked, Only if, then the others), reachable from the internet, due.

## 3. "Stop all scans" is in reach on every page while a scan runs

`PLAN.md` section 5 has the button on Scans and in the search only. `docs/SCAN_CONTROL.md` asks for it on every page.

- **While a scan runs**, the entry "Scans 62%" in the navigation has a small button "Stop" beside it, on every page, for everybody who may stop. It leads to `/stop`, which says what will end and asks for the reason. On a phone it stands in the bar at the top.
- **While nothing runs**, no page shows it.
- **While the stop holds**, the band stands on every page for everybody, as drawn.

## 4. What the owner said, as tests

The one who plays the owner at the end tries these. They are not done when a page looks right, only when a person who knows nothing about the product finds the answer.

1. "I have one server with 8,000 CVEs. What do I do first?" Two clicks at most, and the command is there to copy.
2. "Do these even apply to my machine?" The answer and what was read stand on the page of the vulnerability, without a further click.
3. "What runs on this machine, and which version?" On the page of the machine.
4. "Where is discovery?" In Settings, and nowhere else.
5. "I pressed the button. Was the update installed?" Nobody may believe that a button of the console installs something.
6. No text explains what a number does not mean.
7. "Why is my Windows computer not in the list?" The way to add it is found in Machines.

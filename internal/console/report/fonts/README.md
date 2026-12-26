# Fonts of the reports

| Files | Source | Version | Licence |
| --- | --- | --- | --- |
| `pdf/InstrumentSans-*.ttf`, `pdf/InstrumentSansTabular-*.ttf`, `web/instrument-sans-*.woff2` | Instrument Sans, repository google/fonts, `ofl/instrumentsans` | the variable font of December 2026 | OFL-1.1, `LICENSE-Instrument-Sans.txt` |
| `pdf/SplineSansMono-*.ttf`, `web/spline-sans-mono-*.woff2` | Spline Sans Mono, repository google/fonts, `ofl/splinesansmono` | the variable font of December 2026 | OFL-1.1, `LICENSE-Spline-Sans-Mono.txt` |
| `pdf/NotoSans-*.ttf`, `pdf/NotoSansArabic-Regular.ttf`, `pdf/NotoSansHebrew-Regular.ttf` | Noto Sans, repository google/fonts, `ofl/notosans`, `ofl/notosansarabic`, `ofl/notosanshebrew` | the variable fonts of December 2026 | OFL-1.1, `LICENSE-Noto-Sans.txt` |
| `pdf/DroidSansFallback.ttf` | Droid Sans Fallback of the Android Open Source Project | 2.55b | Apache-2.0, `LICENSE-Droid-Sans-Fallback.txt` |

None of the OFL fonts has a reserved font name, so the changed files keep their names.

The files for PDF are made by `make.py`. It takes fixed weights out of the variable fonts, leaves out letters and features that no report uses, and removes hinting, which paper does not need. The PDF library cannot switch on features of a font. Two features are therefore built in: figures of one width in "Instrument Sans Tabular", for columns of numbers, and the zero with a stroke in Spline Sans Mono, because `0` and `O` must not be mixed up in a version.

The files for HTML are the ones of the console (`design/fonts`). The part with Latin Extended goes into a report only when the report needs it. For other scripts an HTML report uses the fonts of the reader's system.

A letter that no font has is printed as its code, for example `[U+0E40]`. Thai, Devanagari and other scripts that need rules for the order and form of their letters are such a case.

A Word document gets the regular and the semibold face of both families. `fonts.Office` writes the semibold one again with the names and marks of a bold face, because a word processor finds it by them. The letters do not change.

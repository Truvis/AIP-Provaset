"""One reader for the CVE List: rows about Windows and about network systems.

The vendors write into their own records which version ends a flaw. This
package reads those records from one archive of the whole list and writes rows
in the form of SPEC section 7.1, format 1.2 (docs/PLATFORMS.md sections 2.4 and
4.2).

It is not a part of "provaforge bundle" and nothing here can put a file where
a scanner finds it: the owner has not decided yet whether data about Windows
may be used (docs/PLATFORMS.md section 1.4, question 1). write.py refuses a
directory that belongs to the content or holds an index.
"""

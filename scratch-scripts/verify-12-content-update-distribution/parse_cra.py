import sys, re
from bs4 import BeautifulSoup
p = sys.argv[1]
soup = BeautifulSoup(open(p,'rb').read(), 'lxml')
t = soup.get_text('\n')
t = re.sub(r'[ \t\xa0]+', ' ', t)
t = re.sub(r'\n\s*\n+', '\n', t)
open(sys.argv[2],'w').write(t)
print(len(t))

"""Local microbenchmark using only synthetic samples and a temporary database."""
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from vigil_windows.behavior import IsolationForest
from vigil_windows.storage import Store
import tempfile,random,time,statistics
rng=random.Random(430)
rows=[[rng.randrange(8),rng.randrange(25),rng.random()*30,50+rng.random()*5,75+rng.random()] for _ in range(720)]
trains=[]
for i in range(10):
    start=time.perf_counter()
    model=IsolationForest(rows)
    trains.append(1000*(time.perf_counter()-start))
start=time.perf_counter()
for i in range(2000):
    model.classify(rows[i%720])
elapsed=time.perf_counter()-start
print('Median train ms',round(statistics.median(trains),2),'avg classification ms',round(elapsed/2,3))
with tempfile.TemporaryDirectory() as tmp:
    s=Store(Path(tmp)/'test.db')
    t=int(time.time())-15
    batch=[dict(ts=t+j/1000,category='process',source='Processes',action='Started',pid=j,details={'name':'test.exe'}) for j in range(4000)]
    start=time.perf_counter()
    for offset in range(0,len(batch),256):
        s.save(batch[offset:offset+256])
    print('4000 committed process records, seconds',round(time.perf_counter()-start,3))
    t0=time.perf_counter()
    hist=s.history(category='process',limit=100)
    print('100-row filtered read ms',round((time.perf_counter()-t0)*1000,3))
    assert len(hist)==100

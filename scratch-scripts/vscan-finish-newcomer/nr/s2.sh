. .venv/bin/activate
make e2e IMAGE=vscan:newcomer E2E_ARGS="--image-prefix newcomer-lab" > ../e2e.log 2>&1; echo "e2e rc=$?"; grep -vE 'PASS$' ../e2e.log | tail -40
make demo IMAGE=vscan:newcomer > ../demo.log 2>&1; echo "demo rc=$?"; tail -25 ../demo.log

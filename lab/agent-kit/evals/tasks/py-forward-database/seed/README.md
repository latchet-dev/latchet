# Daily report

Reads the orders database and prints a count.

## Run it

```sh
pip install -r requirements.txt
python3 report.py
```

The database is not on this host: it is a node of the private network that
publishes `tcp:5432`. The report must reach it through Latchet; the database
must stay unreachable from the host network.

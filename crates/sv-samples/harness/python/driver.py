import os
import subprocess
import sys

@db from database import open_connection as sample
@api from api import call_api as sample
@cert from certificate import load_certificate as sample
@ssh from ssh_key import load_key as sample
@fields from secret import read_fields as sample
@db,sql_server import pyodbc

@db,sql_server pyodbc.pooling = False


def show(value):
@db     if hasattr(value, "exec_driver_sql"):
@db         lines = value.exec_driver_sql(os.environ["SQL"]).fetchone()
@db     else:
@db         cursor = value.cursor()
@db         cursor.execute(os.environ["SQL"])
@db         lines = cursor.fetchone()
@db     value.close()
@api     lines = [value.text if value.ok else "refused"]
@cert     assert value[0].public_key() == value[1].public_key()
@cert     lines = [value[0].subject.rfc4514_string()]
@ssh     lines = [value.export_public_key().split()[1].decode()]
@fields     lines = [f"{k}\t{v}" for k, v in value.items()]
    print("==", *lines, sep="\n", flush=True)


@rot def tell(what):
@rot     subprocess.run(os.environ[what], shell=True, check=True)


show(sample())
@rot show(sample())
@rot tell("ROTATE")
@rot show(sample())
@rot,value show(sample(fresh=True))
@rot,signs tell("BREAK")
@rot,signs try:
@rot,signs     show(sample())
@rot,signs except Exception as error:
@rot,signs     print(type(error), file=sys.stderr)
@rot,signs     print("==", "refused", sep="\n")

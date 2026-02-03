# src/ingest.py
import pandas as pd

def read_zeek_log(path: str) -> pd.DataFrame:
    """
    Correctly reads a Zeek log by extracting column names
    from the #fields header.
    """
    columns = []

    with open(path, "r") as f:
        for line in f:
            if line.startswith("#fields"):
                columns = line.strip().split("\t")[1:]
                break

    if not columns:
        raise RuntimeError("Could not find #fields header in Zeek log")

    df = pd.read_csv(
        path,
        sep="\t",
        comment="#",
        names=columns,
        na_values="-",
        low_memory=False
    )

    return df


if __name__ == "__main__":
    df = read_zeek_log("data/zeek/conn.log")
    print(df.columns)
    print(df.head())

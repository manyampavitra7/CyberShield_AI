import pandas as pd

new = pd.read_csv("dataset/SMSSpamCollection", sep="\t", names=["label", "text"], quoting=3)
new["label"] = new["label"].map({"spam": "fraud", "ham": "safe"})

old = pd.read_csv("dataset/message_dataset.csv")
data = pd.concat([old, new]).drop_duplicates()
data.to_csv("dataset/message_dataset.csv", index=False)

print(data["label"].value_counts())
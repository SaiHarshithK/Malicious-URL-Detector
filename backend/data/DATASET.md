# Training dataset

The bundled model is trained using the [Kaggle Malicious URLs dataset](https://www.kaggle.com/datasets/sid321axn/malicious-urls-dataset), published as CC0: Public Domain. The dataset description reports 651,191 URLs: 428,103 benign, 96,457 defacement, 94,111 phishing, and 32,520 malware. The published snapshot is from 2021.

Run `python -m app.fetch_dataset` from `backend/` to download and normalize the dataset as `data/urls.csv`. Only the dataset archive is downloaded; URLs from the archive are never opened or visited. Label mapping:

- `benign` → `benign`
- `phishing` → `phishing`
- `defacement` and `malware` → `malicious`

Training deduplicates normalized URLs and samples at most 15,000 URLs per resulting class by default. Metrics are measured on a stratified random URL-level holdout. This split can contain different URLs from the same host on both sides, so scores may overstate performance on new domains. The source data is historical and its category labels inherit the underlying source curation and age limitations.

Dataset source attribution in the Kaggle description includes ISCX-URL-2016, Malware Domain Blacklist, PhishTank, PhishStorm, and Faizan et al.'s URL corpus.

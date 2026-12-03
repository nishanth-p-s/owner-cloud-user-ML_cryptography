import mne

# Paths to the two downloaded files
psg_file = "SC4001E0-PSG.edf"
hypnogram_file = "SC4001EC-Hypnogram.edf"

# Load EEG and other recorded signals
raw = mne.io.read_raw_edf(psg_file, preload=False)

# Load the sleep-stage annotations
annotations = mne.read_annotations(hypnogram_file)

raw.set_annotations(annotations)

print(raw.info)
print(raw.ch_names)
print(annotations)
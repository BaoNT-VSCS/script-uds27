printf "[default]\ninterface = socketcan\nchannel = can0" > $HOME/.canrc
sudo ip link set can0 up type can bitrate 500000
sudo ip link set can0 txqueuelen 10000

# A plug on the outside: a device that somebody puts in has its driver loaded.
mods > $D/m0
st driver-of-a-device usb-before shut "a controller for USB, nothing is plugged in"; fact "ls /sys/bus/usb/devices"; as plain module usbnet + module rndis_host + module cdc_ether + module snd_usb_audio + there '/proc/asound/card*'; as plain ifname rndis_host + ifname cdc_ether
st driver-of-a-device usb-plug open "somebody plugs in a network card for USB"; hostdo "device_add usb-net,id=u1,bus=x.0" 25; fact "ls /sys/bus/usb/devices"; as plain module usbnet + module rndis_host + module cdc_ether; echo "F|loaded by the plug|$(mods | comm -13 $D/m0 - | tr '\n' ' ')"
mods > $D/m1; st sound usb-plug open "somebody plugs in a sound card for USB"; hostdo "device_add usb-audio,id=u2,bus=x.0,audiodev=a0" 25; as plain module snd_usb_audio + there '/proc/asound/card*'; echo "F|loaded by the plug|$(mods | comm -13 $D/m1 - | tr '\n' ' ')"

# Android Studio-তে প্রজেক্ট চালানোর বাংলা নির্দেশনা

এই ZIP-এ Android অ্যাপের সোর্স কোড আছে। এটি এখনো APK নয় এবং বাস্তব মেসেজিং সেবা নয়।

## যা লাগবে

- Android Studio-এর বর্তমান Stable সংস্করণ
- JDK 17 (Android Studio-র bundled JDK ব্যবহার করা যাবে)
- Android SDK Platform 36
- Android Emulator অথবা USB debugging চালু করা Android ফোন
- Gradle 9.6.0 বা Android Studio-র উপযুক্ত Gradle distribution

## চালানোর ধাপ

১. ZIP ফাইলটি Extract করো।

২. Android Studio খুলে **Open** চাপো, তারপর Extract করা `secure-messenger` ফোল্ডারটি নির্বাচন করো। শুধু `app` ফোল্ডার নয়—প্রজেক্টের মূল ফোল্ডারটি খুলবে।

৩. Gradle Sync সম্পন্ন হতে দাও। কোনো SDK Platform 36 না থাকলে Android Studio-র SDK Manager থেকে সেটি ইনস্টল করো।

৪. উপরে Run configuration-এ `app` নির্বাচন করে Emulator চালু করো অথবা USB দিয়ে ফোন সংযুক্ত করো।

৫. Run চাপো। অ্যাপটি `Keel · Preview` নামে দেখা যাবে।

## এই ভার্সনে কী পরীক্ষা করবে

- Inbox থেকে একটি sample conversation খোলা যায় কি না।
- নিচের Spaces, Vault, You ট্যাব বদলায় কি না।
- You স্ক্রিনে Username / Phone number নির্বাচন করা যায় কি না।
- ছোট স্ক্রিনে লেখা কেটে যায় কি না।
- বাংলা কিবোর্ড বা বড় font size-এ layout ভাঙে কি না।

## গুরুত্বপূর্ণ সতর্কতা

- কোনো বাস্তব অ্যাকাউন্ট তৈরি হয় না।
- কোনো মেসেজ পাঠানো হয় না।
- কোনো encryption চালু নেই।
- ফোন নম্বর বা বাস্তব ব্যক্তিগত তথ্য দিয়ে পরীক্ষা করবে না।
- Android Studio-তে Build/Sync error হলে সম্পূর্ণ error text বা screenshot পাঠাবে; আন্দাজে dependency/version বদলাবে না।

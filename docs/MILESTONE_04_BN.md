# KEEL — Development Milestone 04 (বাংলা সারাংশ)

**তারিখ:** ৯ ডিসেম্বর ২০২৬  
**বিষয়:** ডিভাইস বদলালেও ডেটা ফিরে পাওয়া এবং Personal Cloud Archive-এর ভিত্তি

## এই ধাপে কী হয়েছে

1. Chat delivery queue এবং দীর্ঘমেয়াদি chat-history archive-কে আলাদা করার নকশা তৈরি হয়েছে।
2. নতুন ফোনে পুরোনো ফোনের private key কপি না করে recovery secret দিয়ে account root key পুনরুদ্ধার এবং নতুন device key নিবন্ধনের flow নির্ধারণ হয়েছে।
3. ছবি/ভিডিও/ফাইল ফোনে স্থায়ীভাবে জমা না রেখে encrypted cloud object হিসেবে রাখা এবং ফোনকে সীমিত cache হিসেবে ব্যবহারের নকশা করা হয়েছে।
4. encrypted chunk upload-এর server validation contract কোডে যোগ হয়েছে: chunk size, ধারাবাহিক index, SHA-256, মোট ciphertext size এবং quota overflow পরীক্ষা।
5. PostgreSQL-এর জন্য recovery envelope, per-device key envelope, storage quota, archive objects, replicas, snapshots, upload sessions ও audit tables-এর migration draft তৈরি হয়েছে।
6. Backblaze B2, Cloudflare R2, Wasabi ও AWS S3-এর প্রাথমিক storage cost comparison হয়েছে।
7. App Store / Google Play naming policy ও প্রাথমিক brand collision search করা হয়েছে।

## পরীক্ষার ফল

- `go test ./...` — পাস
- `go test -race ./...` — পাস
- `go vet ./...` — পাস

## এখনো তৈরি হয়নি

- PostgreSQL driver/repository এবং migration বাস্তবে apply করা।
- Object storage provider-এর সঙ্গে real upload/download integration।
- Android-এ archive encryption, recovery key UI, automatic backup worker ও restore UI।
- একাধিক provider-এ production replica এবং নিয়মিত restore drill।
- সম্পূর্ণ E2EE chat protocol integration।
- চূড়ান্ত অ্যাপের নাম ও trademark clearance।

**গুরুত্বপূর্ণ:** এই milestone-এ cloud archive বাস্তবে চালু হয়নি। এটি production cloud storage নয়। কোনো ব্যক্তিগত ফাইল বা বাস্তব ব্যবহারকারীর ডেটা এখানে রাখবে না।

Crypto project PLAN + Updates



Select a model of my choice: Model for predicting sleep stage using eeg signals (Can change if necessary)

Dataset: Sleep EDF

Next step: Download the data, train the model, Deploy it (HOW? We will figure it out)



Three interfaces: Owner, User, Cloud

Use FastAPI to create localhost webpages for each of the interfaces

Communication using API





UPDATE: Created 3 python files for each of the entity, and 2 apps, one for cloud and one for owner, it is so basic, we can update it from there



###### **OWNER:**



* BuildModel(D) → M ✅
* DeployModel(M)  ✅✅
* ApproveUser(UID) ✅✅
* ViewNewData()
* DownloadNewData() → D′
* RebuildModel(D, D') → M′
* RemoveUser(UID) ✅✅
* 



###### **SERVER:**



* RequestForUserRegistration() ✅✅
* RequestForApproval(UID) ✅✅
* UpdateModel(M′) ✅✅
* Query(x) → y ✅✅
* StoreFeedback(UID, x, y, f) ✅



###### **USER**



* RequestForRegistration() ✅✅
* RequestForLogin() ✅✅
* RequestForQuery(x) → y ✅✅
* SubmitFeedback(f) ✅-
* RequestForRegistrationStatus() ✅✅





Next Important steps:



1. Include status in user\_registration\_requests ✅
2. Enable API\_key authentication for accessing endpoints ✅ 
3. Create Database for storing misc data ✅
4. Develop an app for User, such that user can login and access the model ✅
5. Add checks for if some data is already in the table, don't add that data (Thoda sa heavy work)



Currently frontend is directly sending feedback to cloud. Do a frontend -> user\_api -> cloud




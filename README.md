# IK2221 NFV Project – Final Version

This directory contains the **final version** of the project to present in class.  
⚠️ It may differ from the version submitted on Canvas.

---

## Running the Project

1. Launch the VM:
   ```bash
   ./cli.sh run_vm
````

2. SSH into the local VM:

   ```bash
   ssh -p 2222 ik2221@localhost
   ```

3. Inside the VM, go to the `skeleton-code` directory and run:

   ```bash
   make topo
   ```

   (This will start the topology.)

4. In another terminal, run:

   ```bash
   make app
   ```

   (This will run the application on the topology.)

---

## Load Balancer

* The load balancer’s virtual service address is:

  ```
  100.0.0.45
  ```

* You should be able to ping it:

  ```bash
  h1 ping 100.0.0.45
  ```

---

## Testing

* A simple curl test:

  ```bash
  h1 curl -X GET http://100.0.0.45
  ```

  > ⚠️ According to the course document, **GET should be blocked and POST should work**.
  > In this version, **GET passes but POST fails**.

* The rest of the **POST test examples** are included in the project description document.

---

## Notes

* The **latest code** is inside the VM after running the above steps.
* You can connect to the VM with **VS Code (Remote SSH)** to browse and edit the code.
* A copy of the latest code is also stored in:

  ```
  final-src.zip
  ```

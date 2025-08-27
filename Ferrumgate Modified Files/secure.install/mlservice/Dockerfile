# Use an official Python runtime as a base image
FROM python:3.10-slim

# Set the working directory in the container
WORKDIR /mlservice

# Copy the current directory contents into the container
COPY . /mlservice

# Install any needed packages specified in requirements.txt
RUN pip install --no-cache-dir -r requirements.txt

# Make port 5000 available (not really needed since pump.py doesn’t serve HTTP)
# EXPOSE 5000

# Run pump.py when the container launches
CMD ["python", "pump.py"]
